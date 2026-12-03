"""Read independently fixed hashes without treating caller-owned files as trust."""

import hashlib
import os
import re

from security_blind_package import MissingPackageInput
from security_prepare import check_digest, strict_json


PREPARATION_PIN = "PreparationEvidenceSHA256"
BATCH_PIN_PREFIX = "CustodyReceiptSHA256."


def windows_local_volume(path):
    if not path.drive or path.drive.startswith("\\\\"):
        return False
    import ctypes
    from ctypes import wintypes

    kind = ctypes.WinDLL("kernel32", use_last_error=True).GetDriveTypeW
    kind.argtypes = [wintypes.LPCWSTR]
    kind.restype = wintypes.UINT
    return kind(path.anchor) == 3  # A local fixed drive, not a network-reported ACL.


def windows_read_only(path, expected_owner):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    get_security = advapi.GetNamedSecurityInfoW
    pointer = ctypes.c_void_p
    get_security.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, *([ctypes.POINTER(pointer)] * 5)]
    get_security.restype = wintypes.DWORD
    convert_sid = advapi.ConvertSidToStringSidW
    convert_sid.argtypes = [pointer, ctypes.POINTER(wintypes.LPWSTR)]
    convert_sid.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [pointer]
    kernel.LocalFree.restype = pointer

    def sid_string(value):
        sid = wintypes.LPWSTR()
        if not convert_sid(value, ctypes.byref(sid)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return sid.value
        finally:
            kernel.LocalFree(ctypes.cast(sid, pointer))

    owner, descriptor = pointer(), pointer()
    result = get_security(str(path), 1, 1, ctypes.byref(owner), None, None, None, ctypes.byref(descriptor))
    if result:
        return False
    try:
        if sid_string(owner) != expected_owner or expected_owner in windows_token_identities(kernel, advapi, sid_string):
            return False
    finally:
        kernel.LocalFree(descriptor)

    open_file = kernel.CreateFileW
    open_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, pointer,
                          wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    open_file.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    invalid = pointer(-1).value
    for candidate in (path, *path.parents):
        rights = (0x10000, 0x40000, 0x80000)  # Delete, change DACL, change owner.
        rights += (2, 4) if candidate == path else (0x40,)  # File write/append or directory delete-child.
        for access in rights:
            handle = open_file(str(candidate), access, 7, None, 3, 0x02000000, None)
            if handle != invalid:
                kernel.CloseHandle(handle)
                return False
            if ctypes.get_last_error() != 5:  # Access denied, rather than missing or indeterminate.
                return False
    return True


def windows_token_identities(kernel, advapi, sid_string):
    import ctypes
    from ctypes import wintypes

    class SidAttributes(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]

    class TokenGroups(ctypes.Structure):
        _fields_ = [("count", wintypes.DWORD), ("groups", SidAttributes * 1)]

    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    token = wintypes.HANDLE()
    open_token = advapi.OpenProcessToken
    open_token.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    open_token.restype = wintypes.BOOL
    token_info = advapi.GetTokenInformation
    token_info.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    token_info.restype = wintypes.BOOL
    if not open_token(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):  # TOKEN_QUERY.
        raise ctypes.WinError(ctypes.get_last_error())

    def info(kind):
        size = wintypes.DWORD()
        token_info(token, kind, None, 0, ctypes.byref(size))
        if not size.value:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(size.value)
        if not token_info(token, kind, buffer, size.value, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buffer

    try:
        user, groups, owner = info(1), info(2), info(4)  # TokenUser, TokenGroups, TokenOwner.
        count = TokenGroups.from_buffer(groups).count
        group_sids = (SidAttributes * count).from_buffer(groups, TokenGroups.groups.offset)
        return {sid_string(SidAttributes.from_buffer(user).sid), sid_string(ctypes.c_void_p.from_buffer(owner).value),
                *(sid_string(group.sid) for group in group_sids)}
    finally:
        kernel.CloseHandle(token)


def independently_read_only(path, principal):
    if not isinstance(principal, dict):
        return False
    owner = principal.get("id")
    if os.name == "nt":
        return (principal.get("kind") == "windows-sid" and isinstance(owner, str) and
                re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", owner) is not None and
                windows_local_volume(path) and windows_read_only(path, owner))
    if (principal.get("kind") != "posix-uid" or type(owner) is not int or owner < 0 or
            owner in (os.geteuid(), os.getuid()) or path.stat().st_uid != owner):
        return False
    effective = os.access in os.supports_effective_ids
    if not effective and os.getuid() != os.geteuid():
        return False
    for candidate in (path, *path.parents):
        access = os.W_OK if candidate == path else os.W_OK | os.X_OK
        if os.access(candidate, access, effective_ids=effective):
            return False
    return True


def read_trust_record(path, binding):
    """Accept fixed values from an existing protected custody record.

    The record repeats the frozen run, protocol, package and custodian
    bindings, and contains preparation_evidence_sha256 and
    custody_receipt_sha256_by_manifest. The frozen custody role can identify
    the owner with custodian_principal {kind: windows-sid|posix-uid, id}.
    The collector does not require a signing format or create this location.
    """
    if path is None:
        return None
    if os.name == "nt" and not windows_local_volume(path.absolute()):
        raise MissingPackageInput("custody-trust-source-not-on-a-local-fixed-volume")
    path = path.resolve(strict=True)
    if not path.is_file() or not independently_read_only(path, binding["custodian_principal"]):
        raise MissingPackageInput("custody-trust-source-not-independently-read-only")
    raw = path.read_bytes()
    stored = strict_json(raw)
    if (any(stored.get(key) != expected for key, expected in binding.items()) or
            not isinstance(stored.get("custody_receipt_sha256_by_manifest"), dict)):
        raise ValueError("The independent custody record does not identify the frozen run, package and role")
    return stored, hashlib.sha256(raw).hexdigest()


def verify_custody_pin(trust, name, observed):
    preparation = name == PREPARATION_PIN
    missing = "independent-preparation-trust-unavailable" if preparation else "independent-batch-authorization-unavailable"
    if trust is None:
        raise MissingPackageInput(missing)
    stored, record_sha = trust
    expected = (stored.get("preparation_evidence_sha256") if preparation else
                stored["custody_receipt_sha256_by_manifest"].get(name.removeprefix(BATCH_PIN_PREFIX)))
    if expected is None:
        raise MissingPackageInput(missing)
    check_digest(expected, "independent custody pin")
    if expected != observed:
        raise ValueError("A supplied receipt disagrees with its independently fixed hash")
    return {"source": "independently-read-only-custody-record", "source_sha256": record_sha, "sha256": expected}

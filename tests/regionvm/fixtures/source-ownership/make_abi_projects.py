"""Write ABI projects and bind their references to an existing native fixture build."""

import hashlib
import json
import shutil
import xml.etree.ElementTree as ET


I32 = {"Type": "i32"}
PTR = {"Type": "ptr", "Access": "unknown", "Escape": "unknown"}
STACK_CALLBACK = {"Type": "fnptr", "Callback": "stack-callback"}
CALLER_CALLBACK = {"Type": "fnptr", "Callback": "caller-callback"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def proof(path, subject, claims, proof_source, observation_path, pdb=None):
    source = [("source-implementation", "../support/" + file.name, sha256(file)) for file in proof_source]
    if pdb:
        source.append(("pdb-types", "../../" + pdb.name, sha256(pdb)))
    fixture = [("native-observation", "../support/" + observation_path.name, sha256(observation_path))]
    emit = lambda objects: [{"kind": kind, "path": relative, "sha256": digest, "version": 1}
                            for kind, relative, digest in objects]
    write_json(path, {"schema_version": 1, "subject": subject, "claims": claims,
                      "proof_refs": emit(source), "fixture_refs": emit(fixture)})
    return {"File": "proof/" + path.name, "SHA256": sha256(path)}


def borrowed_arguments(with_contract):
    flags = {"StackBorrow": "relocatable-sync"} if with_contract else {}
    return [{"Type": "ptr", "Bytes": str(size), "Access": "readwrite", "Escape": "never", **flags} for size in (4, 2)]


def project_row(name, member, site, target, returns, args, expected, callback=None):
    return {"name": name, "member": member, "site": site, "target": target, "returns": returns,
            "args": args, "expected": expected, "callback": callback}


def variants():
    caller_callback = ("caller-callback", "M23CallerCallback", "i32", [I32, PTR])
    stack_callback = ("stack-callback", "M23StackReenter", "void", [])
    unused_borrow_callback = ("stack-callback", "M23BorrowLeaf", "void", [])
    borrow = [*borrowed_arguments(True), STACK_CALLBACK]
    caller = [I32, PTR, CALLER_CALLBACK, I32, I32]
    return [
        project_row("caller-compatible", "M23CallerState", "M23CallerStateCall", "WriteCaller",
                    "i32", caller, "proof-pending", caller_callback),
        project_row("borrow-compatible", "ReenterStackFixture", "M23BorrowCall", "WriteAndReenter",
                    "void", borrow, "proof-pending", stack_callback),
        project_row("malformed-borrow-evidence", "ReenterStackFixture", "M23BorrowCall", "WriteAndReenter",
                    "void", borrow, "interface-evidence-mismatch", stack_callback),
        project_row("borrow-missing-contract", "ReenterStackFixture", "M23BorrowCall", "WriteAndReenter",
                    "void", [*borrowed_arguments(False), STACK_CALLBACK], "unknown-stack-borrow-contract", stack_callback),
        project_row("borrow-retained", "M23EscapedBorrow", "M23EscapedBorrowCall", "RememberBorrow",
                    "void", borrow, "unverified-effect-claim", unused_borrow_callback),
        project_row("borrow-outgoing-alias", "M23OutgoingAlias", "M23OutgoingCall", "WriteBorrowWithFifth",
                    "u32", [*borrow, {"Type": "u32"}, {"Type": "u32"}], "stack-outgoing-alias", unused_borrow_callback),
        project_row("wrong-width", "M23CallerState", "M23CallerStateCall", "WriteCaller",
                    "i32", [{"Type": "i16"}, *caller[1:]], "width-mismatch", caller_callback),
        project_row("owned-target-as-external", "M23LocalCall", "M23LocalCallSite", "M23LocalHelper",
                    "i32", [I32], "external-target-owned-by-region"),
        project_row("retained-callback", "M23RetainCallback", "M23RetainCallbackCall", "RememberCallback",
                    "void", [CALLER_CALLBACK], "unsupported-callback-lifetime", caller_callback),
        project_row("external-fault", "M23CallFault", "M23FaultCallSite", "WriteThenRead",
                    "u32", [PTR, PTR], "pdb-signature-match"),
        project_row("wrong-pdb-type", "M23CallFault", "M23FaultCallSite", "WriteThenRead",
                    "i32", [PTR, PTR], "pdb-signature-mismatch")
    ]


def call_claims(row, layout):
    claims = [{"field": field, "value": argument[field], "arg_index": index}
              for index, argument in enumerate(row["args"])
              for field in ("Access", "Escape", "StackBorrow")
              if argument.get(field, "unknown") != "unknown"]
    if layout is not None:
        for claim in claims:
            if claim["field"] == "StackBorrow":
                claim.update({"original_range": layout["ranges"][claim["arg_index"]],
                              "frame_base": "rsp-at-call", "same_object_with": [0, 1],
                              "allowed_address_observations": ["within-object-pointer-equality"],
                              "lifetime": ["call", "synchronous-callback", "cleanup"],
                              "outgoing_alias_observed": layout["outgoing_alias"]})
    return claims


def make_project(output, observation_path, native, row):
    case = row["name"]
    symbols = native["native_abi"]["caller_map_symbols"]
    imports = {item["site"]: item for item in native["native_abi"]["iat_calls"]}
    direct = {item["site"]: item for item in native["native_abi"]["direct_calls"]}
    layouts = {item["member"]: item for item in native["native_abi"]["stack"]["layouts"]}
    original = (imports | direct)[row["site"]]
    source_rva = original["instruction"]["rva"]

    document = ET.Element("Document", Version="2")
    selection = ET.SubElement(document, "Protection", InputFileName="../stack-borrow.dll", VMBackend="regionvm")
    region = ET.SubElement(ET.SubElement(selection, "Regions"), "Region", Id="tested")
    ET.SubElement(region, "Member", MapAddress=row["member"])
    if row["callback"]:
        ET.SubElement(region, "Member", MapAddress=row["callback"][1])
    if row["site"] in direct:
        ET.SubElement(region, "Member", MapAddress=row["target"])
    ET.SubElement(region, "CallSite", RVA=hex(source_rva), Descriptor="event")
    interfaces = ET.SubElement(selection, "RegionVMInterfaces", Version="1")
    call = ET.SubElement(interfaces, "CallDescriptor", Id="event", ABI="win64", Returns=row["returns"], VarArgs="false",
                         Memory="unknown", Fault="may", Unwind="may", Reenter="may")
    if row["site"] in imports:
        ET.SubElement(call, "Import", DLL=native["input"]["callee"]["file"], Name=row["target"])
        callee = {"module": native["input"]["callee"]["file"], "sha256": native["input"]["callee"]["sha256"],
                  "path": "../../" + native["input"]["callee"]["file"], "import_name": row["target"],
                  "export_rva": original["resolved_export_rva"]}
    else:
        ET.SubElement(call, "ExternalRVA", RVA=hex(original["target_rva"]))
        callee = {"sha256": native["input"]["caller"]["sha256"], "rva": original["target_rva"]}
    for arg in row["args"]:
        ET.SubElement(call, "Arg", **arg)
    subject = {"input_module_sha256": native["input"]["caller"]["sha256"], "descriptor_id": "event",
               "callsites": [{"source_rva": source_rva,
                              "instruction_sha256": hashlib.sha256(bytes.fromhex(original["instruction"]["bytes"])).hexdigest()}],
               "callee": callee}
    sources = [output / "support" / name for name in ("caller.asm", "callee.cpp")]
    claims = call_claims(row, layouts.get(row["member"]))
    if case == "malformed-borrow-evidence":
        malformed = next(claim for claim in claims if claim["field"] == "StackBorrow")
        del malformed["original_range"]
    pdb = None
    if case in ("external-fault", "wrong-pdb-type"):
        pdb = output.parent / native["pdb"]["callee"]["file"]
    if claims or pdb:
        ET.SubElement(call, "Evidence", proof(output / "proof" / (case + "-call.json"), subject, claims, sources,
                                              observation_path, pdb=pdb))
    if row["callback"]:
        id_, member, returns, args = row["callback"]
        lifetime = "unknown" if case == "retained-callback" else "call"
        callback = ET.SubElement(interfaces, "CallbackDescriptor", Id=id_, Region="tested", MapAddress=member,
                                 ABI="win64", Returns=returns, VarArgs="false", Lifetime=lifetime)
        for arg in args:
            ET.SubElement(callback, "Arg", **arg)
        if lifetime == "call":
            callback_subject = {**subject, "descriptor_id": id_, "callback_entry_rva": symbols[member]}
            ET.SubElement(callback, "Evidence", proof(output / "proof" / (case + "-callback.json"), callback_subject,
                                                     [{"field": "Lifetime", "value": "call"}], sources, observation_path))
    path = output / (case + ".vmp")
    ET.indent(document)
    ET.ElementTree(document).write(path, encoding="utf-8", xml_declaration=True)
    return {**row, "project": path.name, "project_sha256": sha256(path), "source_rva": source_rva}


def make_projects(fixture_path, source, selected=None):
    native = json.loads(fixture_path.read_text(encoding="utf-8"))
    output = fixture_path.parent / "projects"
    (output / "proof").mkdir(parents=True)
    (output / "support").mkdir()
    for name in ("caller.asm", "callee.cpp"):
        shutil.copyfile(source / name, output / "support" / name)
    abi = native["native_abi"]
    fields = ("fixture_version", "caller_map_symbols", "iat_calls", "direct_calls", "stack", "native_behavior")
    oracle = {field: abi[field] for field in fields}
    compiler = abi["compiler_type_evidence"]
    if compiler["status"] == "observed":
        oracle["compiler_type_observation"] = {"symbols": compiler["symbols"], "physical_export_types": compiler["physical_export_types"],
                                               "rsds": {key: compiler["debug_directory"][key] for key in ("guid", "age")}}
    observation_path = output / "support" / "native-observations.json"
    write_json(observation_path, {"schema_version": 1, "modules": native["input"], "oracle": oracle})
    rows = [make_project(output, observation_path, native, row) for row in variants()
            if selected is None or row["name"] in selected]
    summary = output / "projects.json"
    write_json(summary, {"format_version": 1, "native_fixture_sha256": sha256(fixture_path), "selections": rows,
                         "native_observations_sha256": sha256(observation_path),
                         "claim_references": "available", "claim_certification": "not_run", "ordinary_console": "not_run"})
    print(summary)

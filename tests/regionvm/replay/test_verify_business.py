"""Check definedness at the return and mini fault observation ports."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verify_business import MINI_FAULT, digest, run_format

WORD_MASK = 0xffffffffffffffff


class BusinessReplayDefinednessTest(unittest.TestCase):
    def test_equal_samples_require_every_observed_bit(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            files = []
            for name in ("business.exe", "business.map"):
                path = root / name
                files.append(path)
                path.write_bytes(b"test artifact")
            image, map_file = [{"file": path.name, "bytes": path.stat().st_size, "sha256": digest(path)}
                               for path in files]
            build = {"artifacts": {"exe": {"input": image, "map": map_file}}}
            args = SimpleNamespace(manifest=root / "manifest.json", output=root / "replay", replay=root / "source-replay")
            native = {"oracles": {"exe": {"symbols": {"FixtureMiniLoad32": 0x1234}}}}
            sentinel = 0xfedcba9876543210
            cases = [
                {"id": "circuit", "command": {"argv": ["", "circuit"]}, "args": [1, 2, 3],
                 "actual": {"exe": {"returned": 0x2a}}, "expected_details": []},
                {"id": MINI_FAULT, "command": {"argv": ["", "mini"]}, "args": [3, 4, 1, 7, 0, 0],
                 "actual": {"dll": {"returned": sentinel},
                            "exe": {"returned": sentinel, "exception_code": "0xc0000005",
                                    "exception_access": 0, "calls": 0}}},
            ]
            for rax_mask, slot_mask in ((WORD_MASK, WORD_MASK), (WORD_MASK ^ 0x10, WORD_MASK),
                                        (WORD_MASK, WORD_MASK >> 1)):
                with self.subTest(rax_mask=hex(rax_mask), slot_mask=hex(slot_mask)):
                    slots = f" 0 {WORD_MASK:x}" * 7
                    input_bytes = "00" * 16
                    normal = f"circuit none 1010 2a 0 0 0 {WORD_MASK:x}{slots} {input_bytes} rax-mask={rax_mask:x}"
                    fault = (f"{MINI_FAULT} read 1234 0 0 0 {sentinel:x} {slot_mask:x}{slots} {input_bytes}"
                             " | 1234:0:0:20:6000:1:0:1")
                    response = SimpleNamespace(returncode=0, stdout=f"{normal}\n{fault}\n", stderr="")
                    with patch("verify_business.subprocess.run", return_value=response) as replay:
                        result = run_format("exe", args, native, build, cases)
                    normal_input, fault_input = replay.call_args.kwargs["input"].splitlines()
                    self.assertIn(" rw+rax-mask ", normal_input)
                    self.assertIn(" mini-na ", fault_input)
                    for row, mask in zip(result["cases"], (rax_mask, slot_mask), strict=True):
                        self.assertEqual(row["native"], row["source"])
                        self.assertEqual(hex(WORD_MASK), row["required_defined_mask"])
                        self.assertEqual(hex(mask), row["source_defined_mask"])
                        self.assertEqual(mask == WORD_MASK, row["match"])


if __name__ == "__main__":
    unittest.main()

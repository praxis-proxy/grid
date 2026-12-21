# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors

"""Exercise the init script with a controlled ModelCar filesystem."""

from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "charts/praxis-gateway/files/modelcar-stage.sh"
)
INPUTS = (
    "model.safetensors",
    "config.json",
    "tokenizer.json",
    "modules.json",
    "1_Pooling/config.json",
)


class TestStaging(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = root / "models"
        self.shared = root / "shared"
        (self.source / "1_Pooling").mkdir(parents=True)
        self.shared.mkdir()
        for name in INPUTS:
            (self.source / name).write_text(name, encoding="utf-8")

    def stage(self):
        return subprocess.run(
            ["/bin/sh", str(SCRIPT), str(self.source), str(self.shared)],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )

    def test_stage_and_retry(self):
        for attempt in range(2):
            with self.subTest(attempt=attempt):
                interrupted = self.shared / "staging"
                interrupted.mkdir()
                (interrupted / "partial").touch()
                result = self.stage()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(interrupted.exists())
                ready = self.shared / "ready"
                self.assertEqual(
                    {path.relative_to(ready).as_posix() for path in ready.rglob("*") if path.is_file()},
                    set(INPUTS),
                )
                for name in INPUTS:
                    self.assertEqual((ready / name).read_bytes(), (self.source / name).read_bytes())
                    self.assertEqual((ready / name).stat().st_mode & 0o777, 0o444)

    def test_invalid_source_cannot_leave_a_completed_tree(self):
        ready = self.shared / "ready"
        source_file = self.source / "model.safetensors"
        for case in ("missing", "symlink", "oversize", "unexpected"):
            with self.subTest(case=case):
                self.assertEqual(self.stage().returncode, 0)
                self.assertTrue(ready.is_dir())
                source_file.unlink()
                if case == "symlink":
                    source_file.symlink_to(self.source / "tokenizer.json")
                elif case == "oversize":
                    with source_file.open("wb") as stream:
                        stream.truncate(805_306_369)
                elif case == "unexpected":
                    source_file.touch()
                    (self.source / ".extra").touch()
                result = self.stage()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(ready.exists())
                source_file.unlink(missing_ok=True)
                source_file.write_bytes(b"model")
                (self.source / ".extra").unlink(missing_ok=True)

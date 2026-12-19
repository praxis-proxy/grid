#!/usr/bin/env python3
"""Check the credential boundary between the GitHub download and upstream tests."""

import importlib.util
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "capture_epp_metrics", Path(__file__).with_name("capture-epp-metrics.py")
)
CAPTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CAPTURE)


class CaptureEnvironmentTests(unittest.TestCase):
    def test_only_download_inherits_credentials(self):
        environment = {
            "PATH": "/usr/bin", "HOME": "/home/test", "TMPDIR": "/tmp",
            "GOCACHE": "/tmp/go-cache", "GOPATH": "/tmp/go-path",
            "GOMODCACHE": "/tmp/go-mod", "GOTOOLCHAIN": "auto",
            "GH_TOKEN": "github-secret", "GITHUB_TOKEN": "another-secret",
            "AWS_SECRET_ACCESS_KEY": "unrelated-secret", "GOFLAGS": "-toolexec=untrusted",
        }
        commands = []

        def run(command, **kwargs):
            commands.append(command[0])
            if command[0] == "gh":
                self.assertNotIn("env", kwargs)
                self.assertEqual(os.environ["GH_TOKEN"], "github-secret")
                with tarfile.open(fileobj=kwargs["stdout"], mode="w:gz") as archive:
                    for directory in ("upstream/pkg/epp/metrics", "upstream/pkg/epp/server"):
                        member = tarfile.TarInfo(directory)
                        member.type = tarfile.DIRTYPE
                        archive.addfile(member)
            else:
                self.assertEqual(command[:2], ["go", "test"])
                passed = kwargs["env"]
                for name in ("GH_TOKEN", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "GOFLAGS"):
                    self.assertNotIn(name, passed)
                for name in ("PATH", "HOME", "TMPDIR", "GOCACHE", "GOPATH", "GOMODCACHE", "GOTOOLCHAIN"):
                    self.assertEqual(passed[name], environment[name])
                self.assertEqual(passed["GRID_EPP_FAIRNESS_SERIES"], "1001")
                self.assertEqual(passed["GRID_EPP_CONFIGURABLE_FAIRNESS"], "true")
                self.assertTrue(passed["GRID_EPP_METRICS_OUTPUT"].endswith("v0.11.0.prom"))
                self.assertTrue(Path(passed["GRID_EPP_MANIFEST_DIR"]).is_dir())

        with tempfile.TemporaryDirectory() as output, patch.dict(os.environ, environment, clear=True):
            with patch.object(CAPTURE.subprocess, "run", side_effect=run):
                CAPTURE.capture("v0.11.0", Path(output))
        self.assertEqual(commands, ["gh", "go"])


if __name__ == "__main__":
    unittest.main()

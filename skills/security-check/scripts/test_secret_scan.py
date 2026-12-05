#!/usr/bin/env python3
"""Tests for secret_scan.py. Run: python3 test_secret_scan.py"""
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret_scan.py")


def write(path, data, mode="w"):
    with open(path, mode) as fh:
        fh.write(data)


def run(*args):
    return subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True)


class SecretScanTests(unittest.TestCase):
    def test_keystore_and_jks_are_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("release.keystore", "upload.jks", "AuthKey.p8", "cert.p12"):
                write(os.path.join(d, name), b"\x00\x01", "wb")
            r = run(d)
            self.assertEqual(r.returncode, 1)
            for name in ("release.keystore", "upload.jks", "AuthKey.p8", "cert.p12"):
                self.assertIn(name, r.stdout)

    def test_file_path_is_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "config.txt")
            write(f, 'password = "hunter2hunter2"\n')
            r = run(f)
            self.assertEqual(r.returncode, 1)
            self.assertIn("hard-coded password or secret", r.stdout)

    def test_clean_file_path_passes(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "ok.txt")
            write(f, "hello\n")
            self.assertEqual(run(f).returncode, 0)

    def test_missing_path_exits_2(self):
        r = run("/no/such/path/anywhere")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no such path", r.stderr)
        self.assertNotIn("No possible secrets", r.stdout)


if __name__ == "__main__":
    unittest.main()

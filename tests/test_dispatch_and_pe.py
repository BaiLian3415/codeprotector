"""Regression tests for the multi-language dispatcher and PE inspection."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
DISPATCH = REPO / "tools" / "protect.py"
PE_INSPECT = REPO / "tools" / "pe_inspect.py"


class DispatchTests(unittest.TestCase):
    def run_dispatch(self, suffix: str, source: str, *, extra=()):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source_path = root / ("input" + suffix)
            output_path = root / ("output" + suffix)
            source_path.write_text(source, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, DISPATCH, source_path, output_path, *extra],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(output_path.is_file())
            self.assertEqual(source_path.read_text(encoding="utf-8"), source)
            return output_path.read_text(encoding="utf-8")

    def test_go_dispatch(self):
        text = self.run_dispatch(".go", 'package main\nfunc main() { println("safe") }\n')
        self.assertNotIn('"safe"', text)
        self.assertIn(r'\x73\x61\x66\x65', text)

    def test_rust_dispatch(self):
        text = self.run_dispatch(".rs", 'fn main() { println!("safe"); }\n')
        self.assertNotIn('"safe"', text)
        self.assertIn(r'\x73\x61\x66\x65', text)

    def test_java_dispatch(self):
        text = self.run_dispatch(".java", 'class Main { void run() { log("safe"); } }\n')
        self.assertNotIn('"safe"', text)
        self.assertIn(r'\u0073\u0061\u0066\u0065', text)

    def test_cpp_requires_explicit_native_tool_when_unavailable(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "input.cpp"
            output = root / "output.cpp"
            source.write_text("int main() { return 0; }\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, DISPATCH, source, output],
                env={"PATH": ""},
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("requires --cpp-tool", result.stderr)
            self.assertFalse(output.exists())

    def test_unknown_extension_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "input.bin"
            output = root / "output.bin"
            source.write_bytes(b"data")
            result = subprocess.run(
                [sys.executable, DISPATCH, source, output],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("unsupported source extension", result.stderr)
            self.assertFalse(output.exists())


class PEInspectTests(unittest.TestCase):
    def test_current_python_executable_report(self):
        if sys.platform != "win32":
            self.skipTest("the current interpreter is not a Windows PE executable")
        result = subprocess.run(
            [sys.executable, PE_INSPECT, sys.executable],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertIn(report["format"], ("PE32", "PE32+"))
        self.assertIn(report["architecture"], ("x86", "x64", "ARM", "ARM64"))
        self.assertIn("mitigations", report)
        self.assertIn("sections", report)
        self.assertGreater(len(report["sections"]), 0)

    def test_invalid_binary_is_rejected_without_output(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "invalid.exe"
            path.write_bytes(b"not a PE")
            result = subprocess.run(
                [sys.executable, PE_INSPECT, path],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("MZ signature", result.stderr)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()

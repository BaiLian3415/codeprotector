import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class GoProtectorTests(unittest.TestCase):
    def test_safe_literals_comments_and_raw_strings(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "input.go"
            output = root / "output.go"
            source.write_text(
                '//go:build windows\npackage main\n// remove\n'
                'var text = "Hello\\n"\nvar raw = `keep // raw`\n', encoding="utf-8")
            subprocess.run([sys.executable, str(ROOT / "tools/go_protector.py"), source, output],
                           check=True)
            result = output.read_text(encoding="utf-8")
            self.assertIn("//go:build windows", result)
            self.assertNotIn("// remove", result)
            self.assertIn(r'"\x48\x65\x6c\x6c\x6f\x0a"', result)
            self.assertIn("`keep // raw`", result)


if __name__ == "__main__":
    unittest.main()

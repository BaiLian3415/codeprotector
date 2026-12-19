import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class RustProtectorTests(unittest.TestCase):
    def test_literals_comments_raw_strings_and_lifetimes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "input.rs"
            output = root / "output.rs"
            source.write_text(
                '//! module docs\nfn main() { let x = "Hello\\n"; '
                'let b = b"OK"; let raw = r###"raw // keep"###; '
                "let lifetime: &'static str = &raw; // remove\n}\n",
                encoding="utf-8")
            subprocess.run([sys.executable, str(ROOT / "tools/rust_protector.py"), source, output], check=True)
            result = output.read_text(encoding="utf-8")
            self.assertIn("//! module docs", result)
            self.assertNotIn("// remove", result)
            self.assertIn(r'"\x48\x65\x6c\x6c\x6f\x0a"', result)
            self.assertIn(r'b"\x4f\x4b"', result)
            self.assertIn('r###"raw // keep"###', result)
            self.assertIn("&'static str", result)


if __name__ == "__main__":
    unittest.main()

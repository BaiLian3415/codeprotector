import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class JavaProtectorTests(unittest.TestCase):
    def test_literals_comments_and_text_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "Input.java"
            output = root / "Output.java"
            source.write_text(
                '/** API docs */\nclass Input { // remove\n'
                '  String text = "Hello\\n"; char c = \'A\';\n'
                '  String block = """raw // keep""";\n}\n', encoding="utf-8")
            subprocess.run([sys.executable, str(ROOT / "tools/java_protector.py"), source, output], check=True)
            result = output.read_text(encoding="utf-8")
            self.assertIn("/** API docs */", result)
            self.assertNotIn("// remove", result)
            self.assertIn(r'"\u0048\u0065\u006c\u006c\u006f\u000a"', result)
            self.assertIn(r"'\u0041'", result)
            self.assertIn('"""raw // keep"""', result)


if __name__ == "__main__":
    unittest.main()

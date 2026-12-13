"""Run with python3 tests/test_cli.py /path/to/codeprotector."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


PASSWORD = b"test-only passphrase"
WRONG = b"another test passphrase"
MARKER = b"private source example"
DATA = MARKER + b"\x00\r\n" + bytes(range(256)) * 257


def flipped(data, index):
    changed = bytearray(data)
    changed[index] ^= 1
    return bytes(changed)


class CommandTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "源码 文件.bin"
        self.source.write_bytes(DATA)

    def invoke(self, *args, password=None, status=0):
        command = [str(EXE), *map(str, args)]
        if password is not None:
            command.append("--password-stdin")
        result = subprocess.run(
            command, cwd=self.root, capture_output=True, timeout=30,
            input=b"" if password is None else password + b"\n",
        )
        output = result.stdout + result.stderr
        if password:
            self.assertNotIn(password, output)
        self.assertNotIn(MARKER, output)
        self.assertNotIn(b"-----BEGIN ENCRYPTED PRIVATE KEY", output)
        self.assertEqual(result.returncode, status, (args, output))

    def test_usage(self):
        self.invoke("--help")
        self.invoke("verify", self.source, status=2)
        self.invoke("encrypt", self.source, "output", status=3)
        self.assertFalse((self.root / "output").exists())

    def test_v1_compatibility(self):
        # Independent AESGCM fixture with salt 00..0f and nonce 10..1b.
        box = self.root / "v1.cprotect"
        box.write_bytes(bytes.fromhex(
            "4350524f54454301000102030405060708090a0b0c0d0e0f1011121314151617"
            "18191a1ba8ab0e1d3f4a34acdd0b7e810e1564847660215a76405c89bb0202cb"
            "fefc455ebc7b5451852dffc72652"
        ))
        out = self.root / "v1.cpp"
        self.invoke("decrypt", box, out, password=PASSWORD)
        self.assertEqual(out.read_bytes(), b"int main() { return 42; }\n")

    def test_round_trip(self):
        for content in (DATA, b""):
            with self.subTest(size=len(content)):
                self.source.write_bytes(content)
                encrypted = self.root / f"{len(content)}.enc"
                restored = encrypted.with_suffix(".out")
                self.invoke("encrypt", self.source, encrypted, password=PASSWORD)
                self.assertNotIn(MARKER, encrypted.read_bytes())
                self.invoke("decrypt", encrypted, restored, password=PASSWORD)
                self.assertEqual(restored.read_bytes(), content)
                self.assertEqual(self.source.read_bytes(), content)
                if content:
                    second = self.root / "second.enc"
                    self.invoke("encrypt", self.source, second, password=PASSWORD)
                    self.assertNotEqual(encrypted.read_bytes(), second.read_bytes())

    def test_authentication_failure_leaves_no_output(self):
        box, out = self.root / "box", self.root / "out"
        self.invoke("encrypt", self.source, box, password=PASSWORD)
        data = box.read_bytes()
        self.invoke("decrypt", box, out, password=WRONG, status=3)
        self.assertFalse(out.exists())
        for bad in (flipped(data, 0), flipped(data, 8), flipped(data, 24),
                    flipped(data, len(data) // 2),
                    flipped(data, -1), data[:-1], data[:8], data + b"!"):
            box.write_bytes(bad)
            self.invoke("decrypt", box, out, password=PASSWORD, status=3)
            self.assertFalse(out.exists())

    def test_password_length(self):
        box = self.root / "box"
        for password in (b"", b"x" * 11, b"x" * 1024, PASSWORD + b"\0suffix"):
            self.invoke("encrypt", self.source, box, password=password, status=3)
            self.assertFalse(box.exists())
        self.invoke("encrypt", self.source, box, password=b"a" * 1023 + b"\r")
        self.invoke("decrypt", box, "restored", password=b"a" * 1023)
        self.assertEqual((self.root / "restored").read_bytes(), DATA)

    def test_bad_paths(self):
        box = self.root / "box"
        for path in (self.root / "missing", self.root):
            self.invoke("encrypt", path, box, password=PASSWORD, status=3)
            self.assertFalse(box.exists())
        self.invoke("keygen", box, box, password=PASSWORD, status=3)
        self.assertFalse(box.exists())
        if os.name == "posix":
            target = self.root / "missing"
            box.symlink_to(target)
            self.invoke("encrypt", self.source, box, password=PASSWORD, status=3)
            self.assertTrue(box.is_symlink())
            self.assertFalse(target.exists())

    def test_file_limit(self):
        with self.source.open("wb") as stream:
            stream.truncate(256 * 1024 * 1024 + 1)
        self.invoke("encrypt", self.source, "oversized", password=PASSWORD, status=3)
        self.assertFalse((self.root / "oversized").exists())

    def test_no_overwrite(self):
        box, key = self.root / "box", self.root / "private.pem"
        self.invoke("encrypt", self.source, box, password=PASSWORD)
        first = box.read_bytes()
        self.invoke("encrypt", self.source, box, password=PASSWORD, status=3)
        self.assertEqual(box.read_bytes(), first)
        self.invoke("decrypt", box, box, password=PASSWORD, status=3)
        self.assertEqual(box.read_bytes(), first)
        self.invoke("keygen", key, self.source, password=PASSWORD, status=3)
        self.assertFalse(key.exists())
        self.assertEqual(self.source.read_bytes(), DATA)

    def test_signatures(self):
        key, pub, sig = (self.root / name for name in ("key.pem", "pub.pem", "data.sig"))
        self.invoke("keygen", key, pub, password=PASSWORD)
        self.assertTrue(key.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertTrue(pub.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----"))
        if os.name == "posix":
            self.assertEqual(key.stat().st_mode & 0o077, 0)
        self.invoke("sign", self.source, key, sig, password=WRONG, status=3)
        self.assertFalse(sig.exists())
        self.invoke("sign", self.source, key, sig, password=PASSWORD)
        self.assertEqual(self.source.read_bytes(), DATA)
        signature = sig.read_bytes()
        self.assertEqual(len(signature), 64)
        self.invoke("verify", self.source, pub, sig)
        openssl = shutil.which("openssl")
        if openssl and subprocess.check_output([openssl, "version"]).startswith(b"OpenSSL 3."):
            (self.root / "data.bin").write_bytes(DATA)
            subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pub.name,
                            "-rawin", "-in", "data.bin", "-sigfile", sig.name],
                           cwd=self.root, check=True, capture_output=True, timeout=15)
        other = self.root / "other.pem"
        self.invoke("keygen", self.root / "other.key", other, password=PASSWORD)
        self.invoke("verify", self.source, other, sig, status=1)
        for bad in (flipped(signature, -1), signature[:-1]):
            sig.write_bytes(bad)
            self.invoke("verify", self.source, pub, sig, status=1)
        sig.write_bytes(signature)
        self.source.write_bytes(b"")
        self.invoke("verify", self.source, pub, sig, status=1)
        self.invoke("sign", self.source, key, sig, password=PASSWORD, status=3)
        self.assertEqual(sig.read_bytes(), signature)
        sig.unlink()
        self.invoke("sign", self.source, key, sig, password=PASSWORD)
        self.invoke("verify", self.source, pub, sig)


if __name__ == "__main__":
    EXE = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()

"""Run with python3 tests/test_cli.py /path/to/codeprotector."""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


PASSWORD = b"test-only passphrase"
WRONG = b"another test passphrase"
MARKER = b"private source example"
DATA = MARKER + b"\x00\r\n" + bytes(range(256)) * 257


def flipped(data, index):
    changed = bytearray(data)
    changed[index] ^= 1
    return bytes(changed)


def pem_der(pem):
    return base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True)


class CommandTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "源码 文件.bin"
        self.source.write_bytes(DATA)

    def invoke(self, *args, password=None, status=0, error=None):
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
        if error is not None:
            self.assertIn(error, result.stderr)
        return result.stdout.replace(b"\r\n", b"\n")

    def test_version(self):
        header = Path(__file__).resolve().parents[1] / "src" / "version.hpp"
        version = re.search(rb'#define\s+CODEPROTECTOR_VERSION\s+"(\d+\.\d+\.\d+)"',
                            header.read_bytes())
        self.assertIsNotNone(version)
        banner = b"CodeProtector " + version.group(1)
        self.assertEqual(self.invoke("--version"), banner + b"\n")
        self.assertIn(banner, self.invoke("--help"))

    def test_usage(self):
        self.invoke("verify", self.source, status=2)
        self.invoke("encrypt", self.source, "output", status=3)
        self.assertFalse((self.root / "output").exists())

    def test_keyfilegen(self):
        key, other = self.root / "密钥 文件", self.root / "other.key"
        output = self.invoke("keyfilegen", key)
        raw = key.read_bytes()
        self.assertEqual(len(raw), 32)
        self.assertNotIn(raw, output)
        self.assertNotIn(raw.hex().encode(), output)
        if os.name == "posix":
            self.assertEqual(key.stat().st_mode & 0o077, 0)
        self.invoke("keyfilegen", other)
        self.assertNotEqual(other.read_bytes(), raw)
        self.invoke("keyfilegen", key, status=3)
        self.assertEqual(key.read_bytes(), raw)

    def test_key_file_usage(self):
        out = self.root / "out"
        self.invoke("keyfilegen", status=2)
        self.invoke("keyfilegen", out, password=PASSWORD, status=2)
        for name in ("--key-file", "--unknown"):
            self.invoke("keyfilegen", name, status=2)
            for command in ("encrypt", "decrypt"):
                self.invoke(command, self.source, name, password=PASSWORD, status=2)
                self.invoke(command, name, out, password=PASSWORD, status=2)
                self.invoke(command, self.source, out, "--key-file", name, status=2)
            self.assertFalse((self.root / name).exists())
        for command in ("encrypt", "decrypt"):
            for options in (("--key-file",), ("--unknown", "key"),
                            ("--key-file", "key", "--key-file", "key"),
                            ("--password-stdin", "--key-file", "key"),
                            ("--key-file", "key", "--password-stdin", "--password-stdin")):
                self.invoke(command, self.source, out, *options, status=2)
        self.assertFalse(out.exists())

    def assert_password_only_decryption(self, box, out):
        key = self.root / "extra.key"
        key.write_bytes(bytes(range(32)))
        self.invoke("decrypt", box, out, "--key-file", key, password=PASSWORD, status=3)
        self.assertFalse(out.exists())
        self.invoke("decrypt", box, out, password=PASSWORD)
        self.assertEqual(out.read_bytes(), b"int main() { return 42; }\n")

    def test_v1_compatibility(self):
        # Independent AESGCM fixture with salt 00..0f and nonce 10..1b.
        box = self.root / "v1.cprotect"
        box.write_bytes(bytes.fromhex(
            "4350524f54454301000102030405060708090a0b0c0d0e0f1011121314151617"
            "18191a1ba8ab0e1d3f4a34acdd0b7e810e1564847660215a76405c89bb0202cb"
            "fefc455ebc7b5451852dffc72652"
        ))
        self.assert_password_only_decryption(box, self.root / "v1.cpp")

    def test_v2_compatibility(self):
        # Generated with hashlib.scrypt and AESGCM, using salt 00..0f and nonce 10..1b.
        box = self.root / "v2.cprotect"
        box.write_bytes(bytes.fromhex(
            "4350524f54454302000102030405060708090a0b0c0d0e0f1011121314151617"
            "18191a1b389facecca72611d10cf75b71d47b669722a339a210917b86ac78682"
            "215b140013ccc01d317342b06962"
        ))
        self.assert_password_only_decryption(box, self.root / "v2.cpp")

    def test_v3_compatibility(self):
        # Same inputs as v2. Python cryptography HKDF-SHA256 over scrypt || 00..1f,
        # salt 00..0f, info b"CodeProtector v3 AES-256-GCM", then AESGCM with header AAD.
        box, key, out = (self.root / name for name in ("v3.cprotect", "v3.key", "v3.cpp"))
        box.write_bytes(bytes.fromhex(
            "4350524f54454303000102030405060708090a0b0c0d0e0f1011121314151617"
            "18191a1b2cd5e51cc35957c54010f9c7e841df23c8c55bd8b156fad30b770c45"
            "4ab13603e234f9f204e286f994a7"
        ))
        key.write_bytes(bytes(range(32)))
        self.invoke("decrypt", box, out, "--key-file", key, password=PASSWORD)
        self.assertEqual(out.read_bytes(), b"int main() { return 42; }\n")

    def test_key_file_round_trip(self):
        key, box, out = (self.root / name for name in ("secret.key", "box", "out"))
        self.invoke("keyfilegen", key)
        raw = key.read_bytes()
        self.invoke("encrypt", self.source, box, "--key-file", key, password=PASSWORD)
        data = box.read_bytes()
        self.assertTrue(data.startswith(b"CPROTEC\x03"))
        self.assertNotIn(raw, data)
        self.assertNotIn(MARKER, data)
        self.invoke("decrypt", box, out, "--key-file", key, password=PASSWORD)
        self.assertEqual(out.read_bytes(), DATA)
        self.assertEqual(key.read_bytes(), raw)

    def test_key_file_failures(self):
        key, box, out = (self.root / name for name in ("secret.key", "box", "out"))
        raw = bytes(range(32))
        key.write_bytes(raw)
        self.invoke("encrypt", self.source, box, "--key-file", key, password=PASSWORD)

        def rejected(command, source, *options, password=PASSWORD):
            self.invoke(command, source, out, *options, password=password, status=3)
            self.assertFalse(out.exists())

        rejected("encrypt", key, "--key-file", key.name)  # Same file, different paths.
        for command, source in (("encrypt", self.source), ("decrypt", box)):
            rejected(command, source, "--key-file", key, password=b"")
            for size in (None, 0, 31, 33):
                invalid = self.root / f"invalid-{size}.key"
                if size is not None:
                    invalid.write_bytes(bytes(range(size)))
                rejected(command, source, "--key-file", invalid)

        rejected("decrypt", box)
        rejected("decrypt", box, "--key-file", key, password=WRONG)
        key.write_bytes(flipped(raw, -1))
        rejected("decrypt", box, "--key-file", key)
        key.write_bytes(raw)
        data = box.read_bytes()
        for index in (8, 24, 36, -1):  # Salt, nonce, ciphertext, tag
            with self.subTest(tampered_byte=index):
                box.write_bytes(flipped(data, index))
                rejected("decrypt", box, "--key-file", key)
        box.write_bytes(b"CPROTEC\x02" + data[8:])
        rejected("decrypt", box)

    def test_round_trip(self):
        for content in (DATA, b""):
            with self.subTest(size=len(content)):
                self.source.write_bytes(content)
                encrypted = self.root / f"{len(content)}.enc"
                restored = encrypted.with_suffix(".out")
                self.invoke("encrypt", self.source, encrypted, password=PASSWORD)
                ciphertext = encrypted.read_bytes()
                self.assertTrue(ciphertext.startswith(b"CPROTEC\x02"))
                self.assertNotIn(MARKER, ciphertext)
                self.invoke("decrypt", encrypted, restored, password=PASSWORD)
                self.assertEqual(restored.read_bytes(), content)
                self.assertEqual(self.source.read_bytes(), content)
                if content:
                    second = self.root / "second.enc"
                    self.invoke("encrypt", self.source, second, password=PASSWORD)
                    self.assertNotEqual(ciphertext, second.read_bytes())

    def test_authentication_failure_leaves_no_output(self):
        box, out = self.root / "box", self.root / "out"
        self.invoke("encrypt", self.source, box, password=PASSWORD)
        data = box.read_bytes()
        self.invoke("decrypt", box, out, password=WRONG, status=3)
        self.assertFalse(out.exists())
        downgraded = b"CPROTEC\x01" + data[8:]
        for bad in (flipped(data, 0), downgraded, flipped(data, 8),
                    flipped(data, 24), flipped(data, len(data) // 2),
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

    def test_key_pair_rollback(self):
        # The public file is published first. A private-path collision must undo it.
        private, public = self.root / "existing.key", self.root / "new.pem"
        private.write_bytes(b"keep")
        before = set(self.root.iterdir())
        self.invoke("keygen", private, public, password=PASSWORD, status=3)
        self.assertEqual(private.read_bytes(), b"keep")
        self.assertEqual(set(self.root.iterdir()), before)

    def test_competing_writers(self):
        target = self.root / "shared.key"
        before = set(self.root.iterdir())

        def create(_):
            return subprocess.run([str(EXE), "keyfilegen", target], cwd=self.root,
                                  capture_output=True, timeout=30).returncode

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sorted(pool.map(create, range(4))), [0, 3, 3, 3])
        self.assertEqual(target.stat().st_size, 32)
        self.assertEqual(set(self.root.iterdir()), before | {target})

    @unittest.skipUnless(sys.platform == "linux", "Linux file size limit")
    def test_interrupted_write_does_not_publish(self):
        import resource
        import signal

        def limit_write():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_FSIZE, (16, 16))
            signal.signal(signal.SIGXFSZ, signal.SIG_DFL)

        # Stop the producer after a partial write, without running C++ destructors.
        target = self.root / "partial.key"
        result = subprocess.run([str(EXE), "keyfilegen", target], cwd=self.root,
                                capture_output=True, timeout=30, preexec_fn=limit_write)
        self.assertEqual(result.returncode, -signal.SIGXFSZ, result.stderr)
        self.assertFalse(target.exists())

    @unittest.skipUnless(os.name == "nt", "Windows ACLs")
    def test_private_output_acls(self):
        def powershell(script):
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 "$ErrorActionPreference = 'Stop'\n" + script],
                cwd=self.root, capture_output=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

        shared = self.root / "shared"
        shared.mkdir()
        powershell(r"""
            $everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
            $acl = [System.IO.Directory]::GetAccessControl('shared')
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                $everyone, 'Read', 'ObjectInherit', 'InheritOnly', 'Allow')
            $acl.AddAccessRule($rule)
            [System.IO.Directory]::SetAccessControl('shared', $acl)
        """)

        self.invoke("encrypt", self.source, "box", password=PASSWORD)
        restored = shared / "restored"
        self.invoke("decrypt", "box", restored, password=PASSWORD)
        self.assertEqual(restored.read_bytes(), DATA)
        self.invoke("keygen", shared / "private.pem", shared / "public.pem", password=PASSWORD)
        self.invoke("keyfilegen", shared / "secret.key")

        powershell(r"""
            $sidType = [System.Security.Principal.SecurityIdentifier]
            $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            foreach ($path in @('shared\restored', 'shared\private.pem', 'shared\secret.key')) {
                $acl = [System.IO.File]::GetAccessControl($path)
                if (!$acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -ne $currentSid) {
                    throw "$path has the wrong owner or allows ACL inheritance"
                }
                $rules = @($acl.GetAccessRules($true, $true, $sidType))
                if ($rules.Count -ne 1 -or $rules[0].IsInherited -or
                    $rules[0].IdentityReference.Value -ne $currentSid -or
                    $rules[0].AccessControlType -ne 'Allow' -or
                    $rules[0].FileSystemRights -ne 'FullControl') {
                    throw "$path is missing the exclusive user access rule"
                }
            }
            $public = [System.IO.File]::GetAccessControl('shared\public.pem')
            $everyoneReads = $public.GetAccessRules($false, $true, $sidType) | Where-Object {
                $_.IdentityReference.Value -eq 'S-1-1-0' -and $_.AccessControlType -eq 'Allow' -and
                ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadData)
            }
            if (!$everyoneReads) { throw 'The public key did not inherit the directory read rule' }
        """)

    def test_fingerprint(self):
        pub = self.root / "pub.pem"
        self.invoke("fingerprint", pub, status=3)
        self.invoke("fingerprint", self.source, status=3)
        self.invoke("keygen", "key.pem", pub, password=PASSWORD)
        der = pem_der(pub.read_bytes())
        pin = hashlib.sha256(der).hexdigest()
        self.assertEqual(self.invoke("fingerprint", pub), pin.encode() + b"\n")
        pub.write_bytes(b"\r\n".join(pub.read_bytes().splitlines()) + b"\r\n")
        self.assertEqual(self.invoke("fingerprint", pub), pin.encode() + b"\n")
        self.invoke("sign", self.source, "key.pem", "data.sig", password=PASSWORD)
        verify = ("verify", self.source, pub, "data.sig")
        self.invoke(*verify, "--fingerprint", pin)
        self.invoke(*verify, "--fingerprint", pin.upper())
        wrong = pin[:-1] + ("0" if pin[-1] != "0" else "1")
        self.invoke(*verify, "--fingerprint", wrong, status=1)
        self.invoke(*verify, "--fingerprint", status=2)
        self.invoke(*verify, "--unknown", pin, status=2)
        for malformed in ("", pin[:-1], pin + "0", "z" + pin[1:]):
            self.invoke(*verify, "--fingerprint", malformed, status=2)

        # Replacing the file, signature and key together passes unpinned verification.
        self.source.write_bytes(flipped(DATA, 0))
        self.invoke(*verify, "--fingerprint", pin, status=1)
        self.invoke("keygen", "other.key", "other.pem", password=PASSWORD)
        self.invoke("sign", self.source, "other.key", "other.sig", password=PASSWORD)
        replaced = ("verify", self.source, "other.pem", "other.sig")
        self.invoke(*replaced)
        self.invoke(*replaced, "--fingerprint", pin, status=1)

    @unittest.skipUnless(os.name == "posix", "select on pipes requires POSIX")
    def test_sign_rejects_replaced_key(self):
        key, other, sig = (self.root / name for name in ("key.pem", "other.pem", "data.sig"))
        self.invoke("keygen", key, "pub.pem", password=PASSWORD)
        self.invoke("keygen", other, "other.pub", password=PASSWORD)
        self.assert_replaced_key_rejected(key, other, "sign", self.source, key, sig)
        self.assertFalse(sig.exists())

    @unittest.skipUnless(os.name == "posix", "select on pipes requires POSIX")
    def test_encrypt_rejects_replaced_key_file(self):
        key, other, box = (self.root / name for name in ("secret.key", "other.key", "box"))
        key.write_bytes(bytes(range(32)))
        other.write_bytes(flipped(key.read_bytes(), -1))
        self.assert_replaced_key_rejected(key, other, "encrypt", self.source, box, "--key-file", key)
        self.assertFalse(box.exists())

    def assert_replaced_key_rejected(self, key, other, *args):
        original = key.stat()
        self.assertEqual(other.stat().st_size, original.st_size)
        os.utime(other, ns=(original.st_atime_ns, original.st_mtime_ns))

        # The CLI reads the key first. Hold back the password's newline until
        # it has consumed the first bytes, so replacement is independent of timing.
        command = [str(EXE), *args, "--password-stdin"]
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as reader, os.fdopen(write_fd, "wb", buffering=0) as writer:
            writer.write(PASSWORD)
            with subprocess.Popen(command, stdin=reader, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as process:
                try:
                    deadline = time.monotonic() + 10
                    while select.select([reader], [], [], 0)[0]:
                        self.assertIsNone(process.poll())
                        self.assertLess(time.monotonic(), deadline)
                        time.sleep(0.01)
                    other.replace(key)
                    writer.write(b"\n")
                    stdout, stderr = process.communicate(timeout=30)
                finally:
                    if process.poll() is None:
                        process.kill()
                self.assertEqual(process.returncode, 3, stderr)
                self.assertEqual(stdout, b"")

    def test_sign_fingerprint(self):
        key, pub, sig = (self.root / name for name in ("key.pem", "pub.pem", "data.sig"))
        self.invoke("keygen", key, pub, password=PASSWORD)
        pin = self.invoke("fingerprint", pub).strip().decode("ascii")
        sign = ("sign", self.source, key)
        self.invoke(*sign, sig, password=PASSWORD)
        for index, value in enumerate((pin, pin.upper(), pin[:32].upper() + pin[32:])):
            pinned = self.root / f"pinned-{index}.sig"
            self.invoke(*sign, pinned, "--fingerprint", value, password=PASSWORD)
            self.assertEqual(pinned.read_bytes(), sig.read_bytes())
            self.invoke("verify", self.source, pub, pinned, "--fingerprint", pin)

        self.invoke("keygen", "other.key", "other.pem", password=PASSWORD)
        out = self.root / "rejected.sig"
        for private, password, status in (("other.key", PASSWORD, 1), (key, WRONG, 3)):
            self.invoke("sign", self.source, private, out, "--fingerprint", pin,
                        password=password, status=status)
            self.assertFalse(out.exists())
        out.write_bytes(b"keep")
        self.invoke(*sign, out, "--fingerprint", pin, password=PASSWORD, status=3)
        self.assertEqual(out.read_bytes(), b"keep")

    def test_sign_fingerprint_usage(self):
        sign = ("sign", self.source, "missing.key")
        out = self.root / "data.sig"
        pin = "a" * 64
        # Bad arguments must be rejected before opening the key or reading a password.
        self.invoke(*sign, "--fingerprint", password=b"", status=2)
        for options in (("--fingerprint",), ("--unknown", pin),
                        ("--fingerprint", pin, "--fingerprint", pin),
                        ("--fingerprint", pin, "--password-stdin")):
            self.invoke(*sign, out, *options, password=b"", status=2)
        for malformed in ("", pin[:-1], pin + "0", "z" + pin[1:]):
            self.invoke(*sign, out, "--fingerprint", malformed, password=b"", status=2)
        self.assertFalse(out.exists())
        self.assertFalse((self.root / "--fingerprint").exists())

    def test_single_pem_key_required(self):
        def invalid_pems(pem, other):
            lines = pem.splitlines()
            begin, end = lines[0], lines[-1]
            encoded = base64.b64encode(pem_der(pem) * 2)
            payload = [encoded[i:i + 64] for i in range(0, len(encoded), 64)]
            return {
                "leading text": b"unexpected text\n" + pem,
                "trailing text": pem + b"unexpected text\n",
                "repeated key": pem + pem,
                "mixed labels": pem + other,
                "nested block": begin + b"\n" + other + pem,
                "embedded NUL": pem.replace(b"\n", b"\n\x00", 1),
                "two DER objects": b"\n".join([begin, *payload, end, b""]),
            }

        key, pub, sig = (self.root / name for name in ("key.pem", "pub.pem", "data.sig"))
        self.invoke("keygen", key, pub, password=PASSWORD)
        self.invoke("sign", self.source, key, sig, password=PASSWORD)
        private_pem, public_pem = key.read_bytes(), pub.read_bytes()
        fingerprint = self.invoke("fingerprint", pub)
        pin = fingerprint.strip().decode("ascii")
        verify = ("verify", self.source, pub, sig)

        for case, invalid in invalid_pems(public_pem, private_pem).items():
            with self.subTest(key="public", case=case):
                pub.write_bytes(invalid)
                self.assertEqual(self.invoke("fingerprint", pub, status=3), b"")
                self.invoke(*verify, status=3)
                self.invoke(*verify, "--fingerprint", pin, status=3)

        for index, (case, invalid) in enumerate(invalid_pems(private_pem, public_pem).items()):
            with self.subTest(key="private", case=case):
                key.write_bytes(invalid)
                rejected_signature = self.root / f"rejected-{index}.sig"
                self.invoke("sign", self.source, key, rejected_signature, password=PASSWORD, status=3)
                self.assertFalse(rejected_signature.exists())

        for padding in (False, True):
            with self.subTest(surrounding_whitespace=padding):
                for path, pem in ((key, private_pem), (pub, public_pem)):
                    crlf = b"\r\n".join(pem.splitlines())
                    path.write_bytes(b" \t\r\n" + crlf + b"\r\n\t " if padding else crlf)
                self.assertEqual(self.invoke("fingerprint", pub), fingerprint)
                self.invoke(*verify, "--fingerprint", pin)
                accepted_signature = self.root / f"accepted-{padding}.sig"
                self.invoke("sign", self.source, key, accepted_signature, password=PASSWORD)
                self.assertEqual(accepted_signature.read_bytes(), sig.read_bytes())

    def assert_kdf_rejected(self, pem, original, replacement):
        der = pem_der(pem)
        self.assertEqual(der.count(original), 1)
        changed = der.replace(original, replacement)
        key = self.root / "invalid-cost.pem"
        key.write_bytes(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n" +
                        base64.encodebytes(changed) + b"-----END ENCRYPTED PRIVATE KEY-----\n")
        self.invoke("sign", self.source, key, "rejected.sig", password=PASSWORD,
                    status=3, error=b"KDF")
        self.assertFalse((self.root / "rejected.sig").exists())

    def test_scrypt_limits(self):
        key = self.root / "key.pem"
        self.invoke("keygen", key, "pub.pem", password=PASSWORD)
        # Consecutive DER integers N, r and p. Keep the encoded lengths fixed.
        original = bytes.fromhex("02024000 020108 020105")
        for r, p in ((8, 33), (16, 1), (8, 0)):
            with self.subTest(r=r, p=p):
                replacement = bytes.fromhex("02024000 0201") + bytes([r, 2, 1, p])
                self.assert_kdf_rejected(key.read_bytes(), original, replacement)

    def test_signatures(self):
        key, pub, sig = (self.root / name for name in ("key.pem", "pub.pem", "data.sig"))
        self.invoke("keygen", key, pub, password=PASSWORD)
        private_pem, public_pem = key.read_bytes(), pub.read_bytes()
        self.assertTrue(private_pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertTrue(public_pem.startswith(b"-----BEGIN PUBLIC KEY-----"))
        # DER encoding of id-scrypt (1.3.6.1.4.1.11591.4.11).
        self.assertIn(bytes.fromhex("06 09 2b 06 01 04 01 da 47 04 0b"), pem_der(private_pem))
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
            password_line = PASSWORD + b"\n"
            extracted = subprocess.run([openssl, "pkey", "-in", key.name, "-passin", "stdin",
                                        "-pubout", "-outform", "DER"], input=password_line,
                                       cwd=self.root, check=True, capture_output=True, timeout=15)
            self.assertEqual(extracted.stdout, pem_der(public_pem))
            # Rewrap the same Ed25519 key with the previous PBKDF2 settings.
            subprocess.run([openssl, "pkcs8", "-topk8", "-in", key.name, "-passin", "stdin",
                            "-out", "legacy.pem", "-passout", "stdin", "-v2", "aes-256-cbc",
                            "-v2prf", "hmacWithSHA256", "-iter", "600000"],
                           input=password_line * 2, cwd=self.root, check=True,
                           capture_output=True, timeout=15)
            self.invoke("sign", self.source, "legacy.pem", "legacy.sig", password=PASSWORD)
            self.assertEqual((self.root / "legacy.sig").read_bytes(), signature)
            # Increase the PBKDF2 iteration count without changing the DER length.
            self.assert_kdf_rejected((self.root / "legacy.pem").read_bytes(),
                                     b"\x02\x03" + (600_000).to_bytes(3, "big"),
                                     b"\x02\x03" + (5_000_001).to_bytes(3, "big"))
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

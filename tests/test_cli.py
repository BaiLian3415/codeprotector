"""Run the CLI, then compile and compare trusted original and transformed fixtures."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest


REPO = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.original = self.root / "test.cpp"
        self.output = self.root / "test.obf.cpp"

    def invoke(self, *args, status=0):
        result = subprocess.run([str(EXE), *map(str, args)], cwd=self.root,
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, status, (args, result.stdout, result.stderr))
        if status:
            self.assertFalse(result.stdout)
            self.assertTrue(result.stderr)
        return result.stdout.decode("utf-8").replace("\r\n", "\n")

    def transform(self, source, *args):
        if isinstance(source, str):
            source = textwrap.dedent(source).encode("utf-8")
        self.original.write_bytes(source)
        self.invoke("obfuscate", self.original, self.output, *args)
        self.assertEqual(self.original.read_bytes(), source)
        return self.output.read_bytes().decode("utf-8")

    def compile_and_run(self, source, *flags, stdin=b""):
        name = self.root / (source.stem + (".exe" if os.name == "nt" else ".out"))
        build = subprocess.run([str(CXX), "-std=c++17", *flags, source, "-o", name],
                               cwd=self.root, capture_output=True, timeout=60)
        self.assertEqual(build.returncode, 0, build.stderr.decode(errors="replace"))
        result = subprocess.run([name], cwd=self.root, input=stdin, capture_output=True, timeout=8)
        return result.returncode, result.stdout.replace(b"\r\n", b"\n"), result.stderr

    def compare(self, *flags, stdin=b"", expected=None):
        original = self.compile_and_run(self.original, *flags, stdin=stdin)
        generated = self.compile_and_run(self.output, *flags, stdin=stdin)
        self.assertEqual(generated, original)
        self.assertEqual(original[0], 0)
        if expected is not None:
            self.assertEqual(generated[1], expected)

    def test_version_and_only_obfuscation(self):
        header = (REPO / "src/version.hpp").read_text(encoding="utf-8")
        version = re.search(r'#define CODEPROTECTOR_VERSION "(\d+\.\d+\.\d+(?:\.[1-9]\d*|stable))"', header)
        self.assertIsNotNone(version)
        banner = "CodeProtector " + version.group(1)
        self.assertEqual(self.invoke("--version"), banner + "\n")
        help_text = self.invoke("--help")
        self.assertIn(banner, help_text)
        self.assertEqual("预发布版" in help_text, not version.group(1).endswith("stable"))
        self.assertIn("obfuscate", help_text)
        self.assertIn("--cfg-depth", help_text)
        self.assertEqual(self.invoke("-h"), help_text)
        self.invoke(status=2)
        for old in ("encrypt", "decrypt", "sign", "verify", "fingerprint", "keygen", "keyfilegen"):
            self.invoke(old, self.original, self.output, status=2)
            self.assertNotRegex(help_text, r"\b" + old + r"\b")
        self.assertFalse(self.output.exists())

    def test_version_bump_stays_in_preview(self):
        # Exercise an isolated copy so tests can never bump the repository.
        script = self.root / "tools" / "bump_patch.py"
        script.parent.mkdir()
        script.write_bytes((REPO / "tools/bump_patch.py").read_bytes())
        header = self.root / "src" / "version.hpp"
        header.parent.mkdir()
        for before, after in (("1.0.0stable", "1.0.1.1"), ("1.0.1.1", "1.0.1.2"),
                              ("1.0.1.9", "1.0.1.10"), ("1.0.1.0", None)):
            with self.subTest(before=before):
                prefix = '#pragma once\n#define CODEPROTECTOR_VERSION "'
                header.write_text(prefix + before + '"\n', encoding="utf-8")
                proc = subprocess.run([sys.executable, script], capture_output=True,
                                      cwd=self.root, timeout=10)
                self.assertEqual(proc.returncode == 0, after is not None, proc.stderr)
                self.assertEqual(header.read_text(encoding="utf-8"), prefix + (after or before) + '"\n')

    def test_invalid_options(self):
        for extra in (("--seed",), ("--seed", "-1"), ("--seed", "2x"),
                      ("--seed", str(2**64)), ("--seed", "1", "--seed", "2"),
                      ("--passes", ""), ("--passes", "cfg,"), ("--passes", "cfg,cfg"),
                      ("--passes", "missing"), ("--std", "cc"), ("--std", "c++17", "--std", "c++20"),
                      ("--cfg-depth",), ("--cfg-depth", "-1"), ("--cfg-depth", "17"),
                      ("--cfg-depth", "8x"), ("--cfg-depth", "4294967296"),
                      ("--cfg-depth", "0", "--cfg-depth", "8"),
                      ("--cfg-depth", "8", "--passes", "rename"),
                      ("--passes", "comments", "--cfg-depth", "0"),
                      ("--password-stdin",), ("--key-file", "unused"), ("-I",), ("-D", "-abc"),
                      ("--other", "arg")):
            with self.subTest(extra=extra):
                self.invoke("obfuscate", self.original, self.output, *extra, status=2)
        self.invoke("obfuscate", self.original, "--passes", status=2)
        self.assertFalse((self.root / "--passes").exists())
        self.assertFalse(self.output.exists())

    def test_fibonacci(self):
        source = (REPO / "examples/fibonacci.cpp").read_bytes()
        text = self.transform(source, "--seed", "42")
        for name in ("current", "following", "index", "next"):
            self.assertNotRegex(text, r"\b" + name + r"\b")
        self.assertIn("#include <iostream>", text)
        self.assertIn("int main()", text)
        self.assertIn("switch", text)
        self.assertIn("case ", text)
        self.assertIn(" ^ ", text)
        self.assertNotIn("codeprotector", text.lower())
        self.compare(expected=b"0 1 1 2 3 5 8 13 21 34\n")
        # The copy distributed with the source must itself be a usable example.
        sample = REPO / "examples/fibonacci.obf.cpp"
        self.assertEqual(sample.read_text(encoding="utf-8"), text.replace("\r\n", "\n"))
        self.output.write_bytes(sample.read_bytes())
        self.assertEqual(self.compile_and_run(self.output), (0, b"0 1 1 2 3 5 8 13 21 34\n", b""))

    def test_seed_and_selected_passes(self):
        original = "int main() { int count = 12; /* note */ count++; --count; return count-12; }\n"
        a = self.transform(original, "--passes", "rename", "--seed", "0")
        self.assertNotIn("count", a)
        self.assertIn("/* note */", a)
        self.assertNotIn("switch", a)
        self.assertEqual(a.count("12;"), 2)
        for seed, name in (("0", "again"), (str(2**64 - 1), "different")):
            self.invoke("obfuscate", self.original, name + ".cpp", "--passes", "rename", "--seed", seed)
            text = (self.root / (name + ".cpp")).read_text(encoding="utf-8")
            self.assertEqual(a == text, seed == "0")
        self.compare()

    def test_scopes_parameters_and_captures(self):
        text = self.transform(r'''
            #include <cstdio>
            struct Counter {
                int total;
                explicit Counter(int total) : total(total) {}
                int value(int total) const { return total + this->total; }
            };
            int shared = 19;
            template<class T> T twice(T arg) { return arg + arg; }
            int main() {
                int shared = 3;
                int score = 5;
                auto increment = [&score](int delta) { score += delta; };
                increment(twice(2));
                { int score = 81; std::printf("%d ", score); }
                auto change = [shared, &alias = shared]() { alias += 2; return shared; };
                int saved = change();
                Counter item(15);
                std::printf("%d %d %d %d %d\n", score, saved, shared, ::shared, item.value(3));
            }
        ''', "--passes", "rename")
        self.assertNotRegex(text, r"\b(score|delta|arg|increment)\b")
        self.assertIn("int total;", text)
        self.assertIn("this->total", text)
        self.assertIn("int shared = 19;", text)
        self.assertIn("twice(", text)
        self.compare(expected=b"81 9 3 5 19 18\n")

    def test_macro_arguments_headers_and_inactive_code(self):
        inc = self.root / "include dir"
        inc.mkdir()
        header = inc / "math.hpp"
        header.write_bytes(b"#define VALUE hidden\n#define JOIN(a, b) a##b\n")
        original = r'''
            #include <cstdio>
            #include "math.hpp"
            #define TEXT(v) #v
            #define SCALE(v) \
                ((v) * 3)
            int hidden = 30;
            int main() {
                int hidden = 7, combined = 8, item = 9, ordinary = 4;
            #if ACTIVE == 1
                int result = VALUE + JOIN(com, bined) + SCALE(item) + ordinary;
            #else
                int result = item + 15; // untouched
            #endif
                std::printf("%s %d\n", TEXT(item), result);
            }
        '''
        text = self.transform(original, "-I", inc, "-D", "ACTIVE=1")
        self.assertIn('#include "math.hpp"', text)
        self.assertIn("#define TEXT(v) #v", text)
        self.assertIn("int result = item + 15; // untouched", text)
        self.assertIn("((v) * 3)", text)
        self.assertNotIn("ordinary", text)
        self.compare("-I", inc, "-DACTIVE=1", expected=b"item 46\n")
        self.compare("-I", inc, "-DACTIVE=0", expected=b"item 24\n")

    def test_local_used_by_included_fragment(self):
        fragment = self.root / "render.inc"
        body = b'std::printf("header %d\\n", value);\n'
        fragment.write_bytes(body)
        text = self.transform(r'''
            #include <cstdio>
            int value = 10;
            int main() {
                int value = 3, another = 5;
            #include "render.inc"
                std::printf("main %d %d\n", value, another);
            }
        ''', "--passes", "rename")
        self.assertIn("int value = 3", text)
        self.assertNotIn("another", text)
        self.assertEqual(fragment.read_bytes(), body)
        self.compare(expected=b"header 3\nmain 3 5\n")

    def test_cfg_depth_seed_and_growth(self):
        code = "int main() { int x = 1; x += 7; x *= 3; return x - 24; }\n"
        default = self.transform(code, "--passes", "cfg", "--seed", "42")
        sizes = {}
        for depth in (0, 1, 4, 8, 16):
            with self.subTest(depth=depth):
                out = self.root / f"depth{depth}.cpp"
                stats = self.invoke("obfuscate", self.original, out, "--passes", "cfg",
                                    "--cfg-depth", str(depth), "--seed", "42")
                generated = out.read_text(encoding="utf-8")
                sizes[depth] = len(generated)
                self.assertEqual(generated == default, depth == 8)
                self.assertEqual(generated.count("x += 7;"), 1)
                self.assertEqual(generated.count("x *= 3;"), 1)
                if depth:
                    self.assertIn(f"路径组合数 {1 << depth}\n", stats)
                else:
                    self.assertEqual(generated.count("case "), 2)
                self.assertEqual(self.compile_and_run(out), (0, b"", b""))
        self.assertEqual(list(sizes.values()), sorted(set(sizes.values())))
        self.assertLess(sizes[16], 3 * sizes[8])
        other = self.root / "other.cpp"
        self.invoke("obfuscate", self.original, other, "--passes", "cfg", "--seed", "43")
        self.assertNotEqual(other.read_text(encoding="utf-8"), default)

    def test_cfg_compiled_route_coverage(self):
        # Instrument the actual generated case labels. Count whole routes,
        # excluding the action following each route. No hashes or estimates.
        source = "int main(){ unsigned n=0; while(n<32768u) ++n; return n!=32768u; }\n"
        self.original.write_text(source, encoding="utf-8")
        probe = r'''
            #include <array>
            #include <cstdio>
            #include <set>
            void observe(unsigned long node) {
                using Path = std::array<unsigned long, DEPTH>;
                static std::set<Path> paths;
                static Path path{};
                static unsigned slot = 0, count = 0;
                if (count == (1u << DEPTH)) return;
                if (slot < DEPTH) { path[slot++] = node; return; }
                slot = 0;
                paths.insert(path);
                if (++count == (1u << DEPTH)) std::printf("%zu\n", paths.size());
            }
        '''
        for depth, seed in ((1, 0), (8, 42), (16, 2**64 - 1)):
            with self.subTest(depth=depth):
                file = self.root / f"trace{depth}.cpp"
                self.invoke("obfuscate", self.original, file, "--passes", "cfg",
                            "--cfg-depth", depth, "--seed", seed)
                generated = file.read_text(encoding="utf-8")
                result, count = re.subn(r"(case (0x[0-9a-f]+u):(?: default:)? \{)",
                                        r"\1 observe(\2);", generated)
                self.assertEqual(count, 2 * depth + 2)
                file.write_text(probe.replace("DEPTH", str(depth)) + result, encoding="utf-8")
                expected = f"{1 << depth}\n".encode("ascii")
                self.assertEqual(self.compile_and_run(file, "-O2"), (0, expected, b""))

    def test_cfg_single_expression_functions(self):
        text = self.transform(r'''
            #include <cstdio>
            void show(int value) { std::printf("%d\n", value); }
            int main() {
                int count = 42;
                show(count);
                return 0;
            }
        ''', "--passes", "cfg", "--seed", "3")
        self.assertEqual(text.count("show(count);"), 1)
        self.assertEqual(text.count("std::printf("), 1)
        self.assertEqual(text.count("for ("), 2)
        self.compare(expected=b"42\n")

    def test_cfg_break_targets_range_for_and_switch(self):
        text = self.transform(r'''
            #include <cstdio>
            int main() {
                int values[] = {1, 2, 3, 4, 5, 6};
                int sum = 0;
                for (int n : values) {
                    if (n == 5) break;
                    switch (n) {
                        case 3:
                            if (sum == 3) break;
                            return 1;
                        default:
                            sum += n;
                    }
                }
                std::printf("%d\n", sum);
            }
        ''', "--passes", "cfg", "--cfg-depth", "16")
        self.assertNotIn("if (n == 5) break;", text)
        self.assertNotIn("if (sum == 3) break;", text)
        self.compare(expected=b"7\n")

    def test_cfg_large_sequence_and_exceptions(self):
        actions = "".join(f"record({i}); " for i in range(70))
        text = self.transform(r'''
            #include <cstdio>
            int n = 0;
            void record(int expected) {
                if (n != expected) throw -1;
                if (n == 66) throw n;
                ++n;
            }
            int main() {
                try { ACTIONS }
                catch (int stopped) { std::printf("%d %d\n", n, stopped); }
            }
        '''.replace("ACTIONS", actions), "--passes", "cfg", "--cfg-depth", "16")
        self.assertEqual(text.count("record("), 71)
        self.compare("-O2", expected=b"66 66\n")

    def test_cfg_scopes_nested_loops_and_lifetimes(self):
        text = self.transform(r'''
            #include <cstdio>
            struct Track {
                int& total;
                explicit Track(int& out) : total(out) { ++total; }
                ~Track() { total += 2; }
            };
            int main() {
                int total = 0;
                for (int i = 0; i < 9; ++i) {
                    Track outer(total);
                    if (i % 3 == 2) continue;
                    for (int j = 0; j <= i; j++) {
                        Track inner(total);
                        if (j > 4) break;
                        total += i * j;
                        ++total;
                    }
                }
                int k = 3;
                while (k-- > 0) if (k) ++total; else total -= 2;
                do {
                    k++;
                    if (k == 1) continue;
                    total += k;
                } while (k < 4);
                if (total > 0) std::printf("%d\n", total); else return 1;
            }
        ''', "--passes", "cfg", "--seed", "42")
        self.assertGreaterEqual(text.count("switch"), 5)
        self.assertIn("Track inner(total)", text)
        self.assertNotIn(" ^ ", text)
        self.compare()

    def test_cfg_condition_evaluated_once(self):
        self.transform(r'''
            #include <cstdio>
            struct Check {
                int& count;
                explicit operator bool() const { return ++count < 5; }
                bool operator!() const = delete;
            };
            int main() {
                int count = 0, events = 0;
                while (Check{count}) {
                    if (++events == 2) continue;
                    ++events;
                }
                if (Check{count}) return 1;
                else std::printf("%d %d\n", count, events);
            }
        ''', "--passes", "cfg")
        self.compare(expected=b"6 8\n")

    def test_cfg_keeps_special_control_flow(self):
        text = self.transform(r'''
            #include <cstdio>
            #include <initializer_list>
            template<typename T> int pick(T value) {
                if constexpr (sizeof(T) == sizeof(int)) return value;
                else return 42;
            }
            int main() {
                int sum = 0;
                for (int k : {1, 2, 3}) sum += k;
                if (int n = pick(sum); n > 0) sum += n;
                int j = 0;
                while (int n = j++ < 2 ? 1 : 0) sum += n;
                switch(sum) { case 14: sum++; break; default: return 2; }
                sum += 1;
                sum *= 2;
                std::printf("%d\n", sum);
            }
        ''', "--passes", "cfg")
        self.assertIn("if constexpr", text)
        self.assertIn("if (int n =", text)
        self.assertIn("while (int n =", text)
        self.compare(expected=b"32\n")

    def test_cfg_preserves_jump_targets(self):
        text = self.transform(r'''
            #include <cstdio>
            int main() {
                int total = 40;
                goto first;
                while (total < 44) {
                    ++total;
                    first: total += 1;
                }
                if (total > 0) std::printf("%d\n", total);
            }
        ''')
        self.assertIn("goto first;", text)
        self.assertIn("first:", text)
        self.assertIn("while", text)
        self.assertIn("switch", text)
        self.compare(expected=b"45\n")

    def test_literals_and_comments(self):
        text = self.transform(r'''
            // SPDX-License-Identifier: MIT
            #include <cstdio>
            constexpr int width = 12;
            static_assert(width == 12);
            int main() {
                int/**/value = 42;
                const int* ptr = 0;
                unsigned x = 42u;
                auto raw = R"tag(/* literal */ // keep)tag";
                // discard this
                auto message = "Text \"quoted\"\\file\n";
                std::printf("%d %s %s %u\n", ptr == nullptr ? value : 0, raw, message, x);
            }
        ''', "--passes", "literals,comments")
        self.assertNotIn("discard this", text)
        self.assertIn("SPDX-License-Identifier", text)
        self.assertIn("int value", text)
        self.assertIn("42u", text)
        self.assertIn("/* literal */ // keep", text)
        self.assertNotIn("quoted", text)
        self.assertIn(" ^ ", text)
        self.compare()

    def test_line_count_bom_crlf_and_paths(self):
        self.original = self.root / "原文件 1.cpp"
        self.output = self.root / "混淆结果 1.cpp"
        raw = (b"\xef\xbb\xbf#include <cstdio>\r\nint main() {\r\n int number = 3;\r\n"
               b" number++; /* two\r\n lines */\r\n --number;\r\n"
               b' std::printf("%d %d", __LINE__, number);\r\n}\r\n')
        self.transform(raw)
        out = self.output.read_bytes()
        self.assertTrue(out.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(out.count(b"\r\n"), raw.count(b"\r\n"))
        self.assertNotIn(b"number", out)
        self.compare(expected=b"7 3")

    def test_cxx20(self):
        original = "consteval int answer(int n) {return n * 2;} int main() {return answer(3) - 6;}"
        self.transform(original, "--std", "c++20")
        self.compare("-std=c++20")

    def test_cxx23_consteval_branch(self):
        text = self.transform(r'''
            constexpr int times(int n) {
                if consteval { return n * 2; }
                else { return n * 3; }
            }
            static_assert(times(3) == 6);
            int main() { int number = 4; return times(number) - 12; }
        ''', "--std", "c++23")
        self.assertIn("if consteval", text)
        self.compare("-std=c++23")

    def test_invalid_source_and_relative_includes(self):
        for data in (b"", b"int main(\n", b"int main(){\0}", b'#include "no-such-header.hpp"\n'):
            self.original.write_bytes(data)
            self.invoke("obfuscate", self.original, self.output, status=3)
            self.assertFalse(self.output.exists())
        self.original.write_bytes(b'#include "local.h"\nint main(){int x = f();return x;}\n')
        (self.root / "local.h").write_bytes(b"int f(){return 0;}\n")
        target = self.root / "subdir" / "result.cpp"
        target.parent.mkdir()
        self.invoke("obfuscate", self.original, target, status=3)
        self.assertFalse(target.exists())
        self.invoke("obfuscate", self.original, target, "-I", self.root)
        self.assertTrue(target.is_file())

    def test_header_shadowed_in_output_directory(self):
        nested = self.root / "subdir"
        nested.mkdir()
        self.original.write_bytes(b'#include "local.h"\nint main() { int x = f(); return x; }\n')
        (self.root / "local.h").write_bytes(b"int f(){return 0;}\n")
        (nested / "local.h").write_bytes(b"int f(){return 1;}\n")
        target = nested / "result.cpp"
        self.invoke("obfuscate", self.original, target, status=3)
        self.assertFalse(target.exists())

    def test_no_silent_noop_or_oversized_input(self):
        self.original.write_bytes(b"int main() {return 0;}")
        self.invoke("obfuscate", self.original, self.output, "--passes", "cfg", status=3)
        with self.original.open("wb") as oversized:
            oversized.truncate(8 * 1024 * 1024 + 1)
        self.invoke("obfuscate", self.original, self.output, status=3)
        self.assertFalse(self.output.exists())

    def test_non_overwrite_and_race(self):
        source = b"int main() { int count = 0; return count; }\n"
        self.original.write_bytes(source)
        self.invoke("obfuscate", self.original, self.original, status=3)
        self.assertEqual(self.original.read_bytes(), source)
        if os.name == "posix":
            link = self.root / "dangling"
            link.symlink_to(self.root / "missing")
            self.invoke("obfuscate", self.original, link, status=3)
            self.assertTrue(link.is_symlink())
        before = set(self.root.iterdir())

        def writer(seed):
            return subprocess.run([EXE, "obfuscate", self.original, self.output, "--seed", str(seed)],
                                  cwd=self.root, capture_output=True, timeout=30).returncode

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sorted(pool.map(writer, range(4))), [0, 3, 3, 3])
        existing = self.output.read_bytes()
        self.assertIn(b"int main()", existing)
        self.invoke("obfuscate", self.original, self.output, status=3)
        self.assertEqual(self.output.read_bytes(), existing)
        self.assertEqual(set(self.root.iterdir()), before | {self.output})
        self.compare()


if __name__ == "__main__":
    EXE = Path(sys.argv.pop(1)).resolve(strict=True)
    # The clang++ driver selects C++ linking by its invocation name.
    CXX = Path(sys.argv.pop(1)).absolute()
    unittest.main()

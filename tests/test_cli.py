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
        self.assertIn("aliases", help_text)
        self.assertIn("structure", help_text)
        self.assertIn("--keep", help_text)
        self.assertIn("--compact", help_text)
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
                      ("--passes", "aliases,aliases"), ("--passes", "structure,structure"),
                      ("--keep",), ("--keep", ""),
                      ("--keep", "2foo"), ("--keep", "a,b"), ("--keep", "x", "--keep", "x"),
                      ("--keep", "value", "--passes", "cfg,literals"),
                      ("--compact", "--compact"), ("--compact", "yes"),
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

    def test_branch_example(self):
        source = REPO / "examples/branches.cpp"
        sample = REPO / "examples/branches.obf.cpp"
        self.original.write_bytes(source.read_bytes())
        stats = self.invoke("obfuscate", self.original, self.output, "--cfg-depth", "4",
                            "--seed", "42", "--keep", "label", "--compact")
        self.assertIn("重排 switch 1", stats)
        self.assertIn("类型别名改名 2", stats)
        text = self.output.read_text(encoding="utf-8")
        self.assertIn("label", text)
        self.assertNotRegex(text, r"\b(Digit|Points|total|number)\b")
        self.assertEqual(text, sample.read_text(encoding="utf-8"))
        self.compare("-O2", expected=b"A=15\nB=26\nC=30\n")

    def test_structure_example(self):
        self.original.write_bytes((REPO / "examples/structure.cpp").read_bytes())
        args = ("--passes", "structure", "--cfg-depth", "0", "--seed", "42")
        stats = self.invoke("obfuscate", self.original, self.output, *args)
        text = self.output.read_text(encoding="utf-8")
        self.assertIn("移动函数定义 3", stats)
        self.assertIn("结构重组 2 个区域，15 个基本块", stats)
        self.assertEqual(text.count("switch ("), 2)
        self.assertEqual(text.count("case "), 15)
        self.assertNotRegex(text, r"\b(if|else|while|break)\b")
        self.assertIn("int combine(int rounds);", text)
        self.assertLess(text.index("int main()"), text.index("int points(int rounds) {"))
        self.assertEqual(text, (REPO / "examples/structure.obf.cpp").read_text(encoding="utf-8"))
        self.compare("-O2", expected=b"2 2 6 5 0 7 8 2 2 2\n")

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
        self.assertNotRegex(text, r"\b(score|delta|arg|increment|alias)\b")
        self.assertIn("int total;", text)
        self.assertIn("this->total", text)
        self.assertIn("int shared = 19;", text)
        self.assertIn("twice(", text)
        self.compare(expected=b"81 9 3 5 19 18\n")

    def test_structured_bindings_and_range_for(self):
        text = self.transform(r'''
            #include <cstdio>
            struct Pair { int low, high; };
            int main() {
                Pair pair{3, 4};
                auto& [lower, upper] = pair;
                ++lower;
                auto sum = [&] { return lower + upper; };
                if (auto [first, second] = pair; first == second) ++upper;
                Pair numbers[] = {{1, 2}, {3, 4}};
                for (auto& [left, right] : numbers) left += right;
                int total = 0;
                for (const auto& [front, last] : numbers) { total += front + last; }
                std::printf("%d %d %d\n", sum(), numbers[0].low, total);
            }
        ''', "--passes", "rename,cfg", "--std", "c++20", "--keep", "right", "--seed", "12")
        self.assertNotRegex(text, r"\b(lower|upper|first|second|left|front|last)\b")
        self.assertIn("right", text)
        self.assertIn("int low, high;", text)
        self.assertGreaterEqual(text.count("switch ("), 3 * 8)
        self.compare("-std=c++20", expected=b"9 3 16\n")

    def test_condition_initializer_bindings(self):
        text = self.transform(r'''
            #include <cstdio>
            int seed = 100;
            int evaluate(int input) {
                using Local = int;
                if (Local seed = input; Local result = seed + 1) return result;
                return 0;
            }
            int main() { std::printf("%d %d %d\n", evaluate(-1), evaluate(3), seed); }
        ''', "--passes", "aliases,rename,cfg", "--seed", "2")
        self.assertNotRegex(text, r"\b(Local|input|result)\b")
        self.assertEqual(len(re.findall(r"\bseed\b", text)), 2)
        self.compare(expected=b"0 4 100\n")

    def test_aliases_bind_by_declaration(self):
        text = self.transform(r'''
            #include <cstdio>
            using Global = long;
            struct Holder { using Member = int; };
            int main() {
                typedef struct { int value; } Record;
                using Local = int;
                typedef Local Number;
                using Pointer = Number*;
                Local score = Local(4);
                Pointer ptr = &score;
                Record item{static_cast<Number>(*ptr)};
                { using Local = char; Local ch = 'a'; score += ch == 'a'; }
                Holder::Member result = score + item.value;
                std::printf("%ld\n", static_cast<Global>(result));
            }
        ''', "--passes", "aliases", "--seed", "22")
        self.assertNotRegex(text, r"\b(Local|Number|Pointer)\b")
        for name in ("Record", "Global", "Member", "score", "item", "ptr"):
            self.assertIn(name, text)
        self.assertNotIn("switch", text)
        self.compare(expected=b"9\n")

    def test_local_enum_constants_are_renamed(self):
        text = self.transform(r'''
            int main() {
                enum class State { cold = 1, hot = 2 };
                State value = State::hot;
                return value != State::hot || static_cast<int>(State::cold) != 1;
            }
        ''', "--passes", "rename", "--seed", "29")
        self.assertNotRegex(text, r"\b(State|cold|hot)\b")
        self.compare()

    def test_function_template_parameters_are_renamed(self):
        text = self.transform(r'''
            template<class Value>
            Value twice(Value input) { return input + input; }
            int main() { return twice(3) != 6; }
        ''', "--passes", "rename", "--seed", "37")
        self.assertNotRegex(text, r"\b(Value|input)\b")
        self.compare()

    def test_function_labels_and_gotos_are_renamed(self):
        text = self.transform(r'''
            int main() {
                int value = 0;
                goto start;
            exit_point:
                return value != 3;
            start:
                ++value;
                if (value < 3) goto start;
                goto exit_point;
            }
        ''', "--passes", "rename", "--seed", "17")
        self.assertNotRegex(text, r"\b(start|exit_point)\b")
        self.compare()

    def test_keep_and_aliases_in_macros_and_headers(self):
        fragment = self.root / "size.inc"
        fragment.write_bytes(b"constexpr int width = sizeof(HeaderType);\n")
        text = self.transform(r'''
            #define CHOOSE Chosen
            using Chosen = long long;
            using HeaderType = long long;
            int main() {
                using HeaderType = char;
            #include "size.inc"
                using Chosen = char;
                using Exposed = int;
                typedef Exposed Scratch;
                Scratch result = width + sizeof(CHOOSE);
                Exposed saved = result;
                { int saved = 1; result += saved; }
                return result + saved - 5;
            }
        ''', "--keep", "saved", "--passes", "aliases,rename", "--keep", "Exposed")
        self.assertNotRegex(text, r"\b(result|Scratch)\b")
        self.assertIn("using Exposed = int", text)
        self.assertIn("using Chosen = char", text)
        self.assertIn("using HeaderType = char", text)
        self.assertEqual(text.count("saved"), 4)
        self.compare()

    def test_keep_utf8_and_generated_names(self):
        source = "int main(){using Count=int; Count 分数=1, next=2;return 分数+next-3;}"
        text = self.transform(source, "--passes", "rename", "--keep", "分数", "--seed", "9")
        self.assertIn("using Count=int", text)
        self.assertIn("分数", text)
        self.assertNotIn("next", text)
        name = re.search(r"\bv[0-9a-f]+\b", text).group()
        second = self.root / "second.cpp"
        self.invoke("obfuscate", self.original, second, "--passes", "rename", "--keep", "分数",
                    "--keep", name, "--seed", "9")
        self.assertNotIn(name, second.read_text(encoding="utf-8"))
        self.compare()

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

    def test_structure_merges_for_do_and_returns(self):
        text = self.transform(r'''
            #include <cstdio>
            int compute(int n) {
                int a = 0, i = 0, j = 0;
                for (i = 0; i < n; ++i) {
                    if ((n + i) % 3 == 0) continue;
                    j = 0;
                    do {
                        if (++j == 2) continue;
                        if (j == 5 || j > n) break;
                        a += j;
                    } while (j <= i);
                    if (a > 50) return a + i;
                }
                if (a % 3) a += i;
                else if (a > 10) --a;
                else a += 2;
                return a;
            }
            int main() {
                const int values[] = {0, 2, 5, 13, 15, 18, 31};
                for (int k : values) std::printf("%d ", compute(k));
            }
        ''', "--passes", "structure", "--cfg-depth", "0", "--seed", "42")
        self.assertEqual(text.count("switch ("), 1)
        self.assertNotRegex(text, r"\b(if|else|while|do|break)\b")
        self.assertNotIn("for (i =", text)
        self.assertEqual(text.count("++i"), 1)
        self.assertEqual(text.count("++j"), 1)
        self.assertEqual(text.count("a += j;"), 1)
        self.compare("-O2", "-Werror=return-type", expected=b"2 3 18 70 64 64 70 ")

    def test_structure_boundaries_with_side_effects_and_exceptions(self):
        text = self.transform(r'''
            #include <cstdio>
            int live = 0, made = 0, freed = 0, tests = 0, advanced = 0;
            struct Guard {
                int value;
                explicit Guard(int n) : value(n) { ++made; ++live; }
                Guard(const Guard&) = delete;
                ~Guard() { --live; ++freed; }
                explicit operator bool() & { ++tests; return value < 6; }
                bool operator!() const = delete;
            };
            int run(int stop) {
                int sum = 0;
                for (Guard gate{0}; gate; ++gate.value, ++advanced) {
                    if (gate.value == 1) continue;
                    if (gate.value == stop) break;
                    if (gate.value == 4) throw sum;
                    if (gate.value % 2 == 0) {
                        Guard local{gate.value};
                        sum += live;
                    }
                }
                return sum;
            }
            int main() {
                int a = run(3);
                try { run(6); return 1; }
                catch (int b) {
                    std::printf("%d %d %d %d %d %d %d\n", a, b, live, made, freed, tests, advanced);
                }
            }
        ''', "--passes", "structure", "--cfg-depth", "16", "--seed", "1")
        self.assertNotIn("for (Guard gate", text)
        self.assertNotIn("if (gate.value", text)
        self.assertEqual(text.count("Guard local{gate.value}"), 1)
        self.assertEqual(text.count("throw sum;"), 1)
        self.compare("-O2", expected=b"4 4 0 6 6 9 7\n")

    def test_structure_nested_for_scopes_and_shadowing(self):
        text = self.transform(r'''
            #include <cstdio>
            int marks = 0, live = 0, total = 0;
            struct Tick {
                int j;
                Tick(int k) : j(k) { ++live; }
                ~Tick() { ++marks; --live; }
            };
            auto eval(int n) {
                int sum = 0;
                for (int i = 0; i < n; ++i) {
                    if (i == 2) continue;
                    for (Tick i{0}; i.j < 6; ++i.j) {
                        if (i.j == 1) continue;
                        if (n == 5 && i.j == 3) return sum + live;
                        if (i.j == 4) break;
                        sum += i.j + live;
                    }
                    total += live;
                    if (i > 4) break;
                    sum += i;
                }
                if (n == 6) return eval(5) + sum;
                return sum;
            }
            int main() {
                int x = eval(6);
                int y = eval(8);
                std::printf("%d %d %d %d %d\n", x, y, marks, live, total);
            }
        ''', "--passes", "structure", "--cfg-depth", "0", "--seed", "7")
        self.assertNotRegex(text, r"\b(if|break)\b|for \((int|Tick)\b")
        self.assertEqual(text.count("Tick i{0};"), 1)
        self.assertLess(text.index("return sum + live;"), text.index("return eval(5)"))
        self.assertEqual(text.count("\n"), self.original.read_bytes().count(b"\n"))
        self.compare("-O2", "-Werror=return-type", expected=b"53 48 11 0 0\n")

    def test_structure_preserves_locals_at_scope_exits(self):
        text = self.transform(r'''
            #include <cstdio>
            int live = 0, destroyed = 0;
            struct Guard {
                Guard() { ++live; }
                ~Guard() { --live; ++destroyed; }
            };
            auto calculate(int stop) {
                int sum = 0;
                for (int i = 0; i < 5; ++i) {
                    if (i == 0) { Guard g; sum += live; continue; }
                    if (stop == 1) { Guard g; int answer = sum + live; return answer; }
                    if (stop == 2) { Guard g; throw sum + live; }
                    if (i == 3) { Guard g; sum += live; break; }
                    sum += i + live;
                }
                return sum;
            }
            int main() {
                int a = calculate(0);
                int b = calculate(1);
                try { calculate(2); return 1; }
                catch (int c) { std::printf("%d %d %d %d %d\n", a, b, c, live, destroyed); }
            }
        ''', "--passes", "structure", "--cfg-depth", "0", "--seed", "12")
        self.assertNotRegex(text, r"\b(if|break)\b|for \(int i")
        self.assertEqual(text.count("Guard g;"), 4)
        self.assertIn("int answer = sum + live; return answer;", text)
        self.compare("-O2", "-Werror=return-type", expected=b"5 2 2 0 6\n")

    def test_structure_deduced_recursion_and_dead_tail(self):
        text = self.transform(r'''
            #include <cstdio>
            auto twice(int n) {
                if (!n) return 1;
                return 2 * twice(n - 1);
            }
            int pick(int n) {
                if (n > 3) return 4;
                else return n;
                ++n;
            }
            int main() {
                auto fib = [](auto& self, int n) {
                    if (n < 2) return n;
                    return self(self, n - 1) + self(self, n - 2);
                };
                std::printf("%d %d %d\n", twice(5), fib(fib, 7), pick(5));
            }
        ''', "--passes", "structure", "--seed", "1", "--cfg-depth", "4")
        self.assertLess(text.index("return 1;"), text.index("return 2 * twice"))
        self.assertLess(text.index("return n;", text.index("auto fib")), text.index("return self("))
        self.assertNotIn("if (!n)", text)
        self.compare("-O2", "-Werror=return-type", expected=b"32 13 4\n")

    def test_structure_orders_definitions_without_changing_overloads(self):
        text = self.transform(r'''
            #include <cstdio>
            namespace calc {
                int pick(long value) { return 10 + int(value); }
                int before() { return pick(2); }
                int pick(int value) { return 20 + value; }
                int after() { return pick(2); }
                [[nodiscard]] int attributed() { return 3; }
                int optional(int value = 9) { return value; }
            }
            static int sum(int a,
                           int b) noexcept { return a + b; }
            static int both() { return sum(calc::before(), calc::after()); }
            int main() {
                std::printf("%d %d %d %d %d\n", calc::before(), calc::after(),
                            calc::attributed(), calc::optional(), both());
            }
        ''', "--passes", "structure", "--cfg-depth", "0", "--seed", "11")
        self.assertLess(text.index("int before() {"), text.index("int pick(long value) {"))
        self.assertLess(text.index("int before() {"), text.index("int pick(int value) {"))
        self.assertLess(text.index("int after() {"), text.index("int pick(int value) {"))
        self.assertIn("[[nodiscard]] int attributed() {", text)
        self.assertEqual(text.count("int value = 9"), 1)
        self.assertEqual(text.count("\n"), self.original.read_bytes().count(b"\n"))
        self.compare("-O2", expected=b"12 22 3 9 34\n")

    def test_structure_does_not_move_across_global_declarations(self):
        text = self.transform(r'''
            int first() { return 1; }
            int value = 4;
            int second() { return value; }
            int main() { return second() - 4; }
        ''', "--passes", "structure", "--cfg-depth", "0", "--seed", "7")
        self.assertLess(text.index("int first()"), text.index("int second()"))
        self.assertLess(text.index("int value = 4;"), text.index("int second()"))
        self.compare()

    def test_structure_named_signatures_and_short_functions(self):
        text = self.transform(r'''
            #include <string>
            struct Value { unsigned n; };
            using Number = unsigned;
            std::string text(const Value& v) { return std::to_string(v.n); }
            Value make(Number n) noexcept { unsigned copy = n; return {copy}; }
            int main() { return text(make(44)) != "44"; }
        ''', "--passes", "structure", "--cfg-depth", "1", "--seed", "17")
        self.assertEqual(text.count("return {copy};"), 1)
        self.assertEqual(text.count("switch ("), 6)
        self.assertLess(text.index("int main() {"), text.index("std::string text(const Value& v) {"))
        self.assertIn("std::string text(const Value& v);", text)
        self.assertIn("Value make(Number n) noexcept {", text)
        self.compare("-O2", "-Werror=return-type")

    def test_structure_preserves_external_jumps_and_macros(self):
        text = self.transform(r'''
            #include <cstdio>
            #define LABEL(x) #x
            int main() {
                int n = 0;
                goto entry;
                while (n < 5) {
                    n += 4;
                    entry: n += 1;
                }
                switch (n) {
                    case 0: if (false) { case 6: ++n; }
                    break;
                    default: return 1;
                }
                if (n == 7) n *= 2;
                else n -= 2;
                n += 1;
                std::printf("%s %d %d\n", LABEL(n    +    3), n, __LINE__);
            }
        ''', "--passes", "structure", "--compact", "--seed", "95")
        self.assertIn("goto entry;", text)
        self.assertIn("while(n<5)", text)
        self.assertIn("if(false){case 6:", text)
        self.assertIn("LABEL(n    +    3)", text)
        self.assertNotIn("if(n==7)", text)
        self.assertEqual(text.count("\n"), self.original.read_bytes().count(b"\n"))
        self.compare()

    def test_structure_large_runs_and_seed(self):
        actions = "".join(f"x = x * 3u + {i}u;\n" for i in range(140))
        source = '#include <cstdio>' + '\nint main(){ unsigned x=1;\n' + actions
        source += 'std::printf("%u\\n", x);\n}\n'
        args = ("--passes", "structure", "--cfg-depth", "0")
        text = self.transform(source, *args, "--seed", "41")
        self.assertEqual(text.count("switch ("), 3)
        self.assertEqual(text.count("case "), 141)
        self.assertEqual(text.count("x = x * 3u"), 140)
        self.assertEqual(text.count("\n"), source.count("\n"))
        order = re.findall(r"x = x \* 3u \+ (\d+)u;", text)
        self.assertCountEqual(map(int, order), range(140))
        self.assertNotEqual(order[0], "0")
        for seed in ("41", "42"):
            path = self.root / f"again-{seed}.cpp"
            self.invoke("obfuscate", self.original, path, *args, "--seed", seed)
            self.assertEqual(text == path.read_text(encoding="utf-8"), seed == "41")
        self.compare("-O2")

    def test_structure_and_cfg_are_independent(self):
        source = "int main(){ int n=0; while(n<8){ ++n; if(n==4) break; } return n-4; }\n"
        text = self.transform(source, "--passes", "structure", "--cfg-depth", "2", "--seed", "51")
        self.assertEqual(text.count("switch ("), 3)
        self.assertIn("n-4", text)
        self.assertNotIn("break; } return", text)
        self.assertNotIn("if(n==4)", text)
        self.compare()
        local = self.root / "local.cpp"
        stats = self.invoke("obfuscate", self.original, local, "--passes", "cfg",
                            "--cfg-depth", "2", "--seed", "51")
        self.assertNotIn("结构重组", stats)
        self.assertGreater(local.read_text(encoding="utf-8").count("switch ("), 3)
        self.assertEqual(self.compile_and_run(local), (0, b"", b""))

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
        self.assertNotIn("if (int n =", text)
        self.assertNotIn("while (int n =", text)
        fallback = self.root / "classic.cpp"
        self.invoke("obfuscate", self.original, fallback, "--passes", "cfg", "--cfg-depth", "0")
        classic = fallback.read_text(encoding="utf-8")
        self.assertIn("if (int n =", classic)
        self.assertIn("while (int n =", classic)
        self.assertEqual(self.compile_and_run(fallback), (0, b"32\n", b""))
        self.compare(expected=b"32\n")

    def test_declared_conditions_and_object_lifetimes(self):
        text = self.transform(r'''
            #include <cstdio>
            int live = 0, tests = 0, made = 0, freed = 0;
            struct Guard {
                int value;
                explicit Guard(int n) : value(n) { ++live; ++made; }
                Guard(const Guard&) = delete;
                ~Guard() { --live; ++freed; }
                explicit operator bool() & { ++tests; return value > 0; }
                bool operator!() const = delete;
            };
            int main() {
                int n = 4, total = 0;
                if (Guard outer{2}; Guard inner{outer.value}) {
                    if (live != 2) return 1;
                    total += inner.value;
                }
                if (Guard bad{0}) return 2; else total += live;
                if (++total; total < 5) ++total;
                while (Guard item{n--}) {
                    if (live != 1) return 3;
                    if (item.value == 3) continue;
                    total += item.value;
                }
                while (Guard item{1}) { if (item.value) break; }
                std::printf("%d %d %d %d %d %d\n", n, total, live, tests, made, freed);
            }
        ''', "--passes", "cfg", "--cfg-depth", "16", "--seed", "0")
        self.assertNotIn("if (Guard", text)
        self.assertNotIn("while (Guard", text)
        self.assertEqual(text.count("++total;"), 2)
        self.compare("-O2", expected=b"-1 12 0 8 9 9\n")

    def test_for_decision_object_preserves_compiler_lifetime(self):
        text = self.transform(r'''
            #include <cstdio>
            int live = 0, destroyed = 0, checks = 0, moves = 0, during = 0;
            struct Step {
                int value;
                explicit Step(int n) : value(n) { ++live; }
                Step(const Step&) = delete;
                ~Step() { --live; ++destroyed; }
                explicit operator bool() & { ++checks; return value < 5; }
            };
            int advance() { during += live; ++moves; return 1; }
            int main() {
                int sum = 0;
                for (int i = 0; Step gate{i}; i += advance()) {
                    if (gate.value == 1) continue;
                    if (gate.value == 4) break;
                    sum += gate.value;
                }
                for (int i = 3; Step other{i}; i += advance()) continue;
                int count = 2;
                for (; int rest = count--; ) sum += rest;
                std::printf("%d %d %d %d %d %d\n", sum, moves, checks, destroyed, live, during);
            }
        ''', "--passes", "cfg", "--cfg-depth", "16", "--seed", "100")
        self.assertIn("; Step gate", text)
        self.assertIn("; Step other", text)
        self.assertNotIn("for (; int rest", text)
        original = self.compile_and_run(self.original, "-O2")
        self.assertEqual(original[0], 0)
        self.assertIn(original[1], (b"8 6 8 8 0 0\n", b"8 6 8 8 0 6\n"))
        self.assertEqual(self.compile_and_run(self.output, "-O2"), original)

    def test_for_scalar_condition_break_and_continue(self):
        text = self.transform(r'''
            #include <cstdio>
            int main() {
                int sum = 0, moves = 0;
                for (int i = 0; int n = 6 - i; ++moves, i += (n > 0)) {
                    if (n == 5) continue;
                    if (n == 3) break;
                    sum += n;
                }
                std::printf("%d %d\n", sum, moves);
            }
        ''', "--passes", "cfg", "--seed", "1")
        self.assertNotIn("for (int i", text)
        self.assertEqual(text.count("++moves"), 1)
        self.compare(expected=b"10 3\n")

    def test_nested_semicolons_and_external_switch_label(self):
        text = self.transform(r'''
            #include <cstdio>
            int main() {
                int total = 0;
                for (int i = [] { int start = 1; return start; }(); i <= 3; [&] { ++i; }()) {
                    switch (i) {
                        case 1: total += i; break;
                        case 2: continue;
                        default: total += 3; break;
                    }
                    ++total;
                }
                if (auto delta = [] { int k = 3; return k; }(); delta > 1) total += delta;
                switch (total) {
                    case 1: if (false) { case 9: ++total; }
                    break;
                    default: return 1;
                }
                std::printf("%d\n", total);
            }
        ''', "--passes", "cfg", "--seed", "8")
        self.assertNotIn("for (int i", text)
        self.assertNotIn("if (auto delta", text)
        self.assertIn("if (false) { case 9:", text)
        self.compare(expected=b"10\n")

    def test_switch_reorders_whole_fallthrough_chains(self):
        text = self.transform(r'''
            #include <cstdio>
            int main() {
                int count = 0;
                for (int v = 0; v < 7; ++v) {
                    int out = 0;
                    switch (int k = (++count, v); k) {
                        case 0: case 1: out = 8; break;
                        case 2: out = 2; [[fallthrough]];
                        case 3: out += 4; break;
                        case 4: { int value = 10; out = value; break; }
                        case 5: continue;
                        default: out = -1;
                    }
                    std::printf("%d ", out);
                }
                std::printf("%d\n", count);
            }
        ''', "--passes", "cfg", "--seed", "42")
        self.assertNotEqual(re.findall(r"case (\d+):", text), list("012345"))
        self.assertIn("case 0: case 1:", text)
        self.assertRegex(text, r"case 2: out = 2; \[\[fallthrough\]\];\s+case 3:")
        self.assertGreater(text.index("default: out"), text.rindex("case "))
        self.compare(expected=b"8 8 6 4 10 -1 7\n")

    def test_switch_shared_declaration_and_macro_stay_in_order(self):
        text = self.transform(r'''
            #define WORK(x) ++(x)
            int main() {
                int n = 1;
                switch (n) { case 0: int v; v=2; n=v; break; case 1: v=3; n=v; break; }
                switch (n) { case 3: WORK(n); break; case 4: --n; break; }
                if (n == 4) return 0;
                return 1;
            }
        ''', "--passes", "cfg")
        self.assertLess(text.index("case 0:"), text.index("case 1:"))
        self.assertLess(text.index("case 3:"), text.index("case 4:"))
        self.compare()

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
        target = re.search(r"goto (v[0-9a-f]+);", text)
        self.assertIsNotNone(target)
        self.assertIn(target.group(1) + ":", text)
        self.assertNotIn("goto first;", text)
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
        self.assertNotRegex(text, r"\b42u\b")
        self.assertIn("/* literal */ // keep", text)
        self.assertNotIn("quoted", text)
        self.assertIn(" ^ ", text)
        self.compare()

    def test_boolean_literals_are_obfuscated(self):
        text = self.transform(r'''
            #include <type_traits>
            static_assert(true);
            static_assert(!false);
            int main() {
                bool value = true;
                return value != true || false;
            }
        ''', "--passes", "literals", "--seed", "13")
        self.assertNotRegex(text, r"\b(true|false)\b")
        self.assertIn(" != 0u", text)
        self.compare()

    def test_floating_literals_are_obfuscated(self):
        text = self.transform(r'''
            #include <cstdio>
            #include <type_traits>
            constexpr float fraction = 0.1f;
            constexpr double pi = 3.141592653589793;
            constexpr long double amount = 2.5L;
            static_assert(std::is_same_v<decltype(fraction), const float>);
            static_assert(std::is_same_v<decltype(pi), const double>);
            static_assert(std::is_same_v<decltype(amount), const long double>);
            int main() {
                std::printf("%.3f %.15f %.1Lf\n", fraction, pi, amount);
                return fraction <= 0.0f || pi <= 3.14 || amount != 2.5L;
            }
        ''', "--passes", "literals", "--seed", "31")
        for token in ("0.1f", "3.141592653589793", "2.5L", "3.14", "0.0f"):
            self.assertNotIn(token, text)
        self.assertIn("0x", text)
        self.compare(expected=b"0.100 3.141592653589793 2.5\n")

    def test_integer_bases_suffixes_and_overload_resolution(self):
        text = self.transform(r'''
            #include <type_traits>
            #define LARGE_DECIMAL decltype(2147483648)
            #define LARGE_HEX decltype(0x80000000)
            constexpr int pick(int) { return 1; }
            constexpr int pick(unsigned) { return 2; }
            constexpr int pick(long long) { return 3; }
            constexpr auto operator""_km(unsigned long long n) { return n * 1000; }
            static_assert(pick(0b1010'1010) == 1);
            static_assert(pick(052u) == 2);
            static_assert(pick(0X123'ABCll) == 3);
            static_assert(std::is_same_v<decltype(2'147'483'648), LARGE_DECIMAL>);
            static_assert(std::is_same_v<decltype(0x8000'0000), LARGE_HEX>);
            static_assert(std::is_same_v<decltype(123Lu), unsigned long>);
            static_assert(std::is_same_v<decltype(123uLL), unsigned long long>);
            static_assert(18'446'744'073'709'551'615ULL == ~0ULL);
            static_assert(0xffff'ffff'ffff'ffffll == ~0ULL);
            static_assert(0b110_km == 6000);
            int main() {
                int* a = 0U;
                long* b = 0x0LL;
                const char* c = 00;
                return a || b || c || 0b0011 + 010 + 0Xf != 26;
            }
        ''', "--passes", "literals", "--seed", "3")
        for token in ("0b1010'1010", "052u", "0X123'ABCll", "2'147'483'648",
                      "123Lu", "123uLL", "18'446'744'073'709'551'615ULL"):
            self.assertNotIn(token, text)
        self.assertIn("0b110_km", text)
        self.assertIn("0b0LL", text)
        self.compare("-O2")

    def test_characters_and_prefixed_literals(self):
        text = self.transform(r'''
            #include <cstdio>
            #include <type_traits>
            constexpr char operator""_id(char c) { return c; }
            constexpr int operator""_size(const char*, unsigned long long n) {
                return static_cast<int>(n);
            }
            constexpr auto narrow = 'A';
            constexpr auto wide = L'B';
            constexpr auto alpha = u"AB";
            constexpr auto beta = U"BC";
            constexpr auto gamma = u8"CD";
            constexpr auto tagged = "AB"_size;
            static_assert(std::is_same_v<decltype(u'X'), char16_t>);
            static_assert(std::is_same_v<decltype(U'Q'), char32_t>);
            static_assert('X'_id == 88 && tagged == 2 && '\x42' == 66);
            int main() {
                std::printf("%c %d %d %d %s\n", narrow, int(wide), int(alpha[1]), int(beta[1]), gamma);
            }
        ''', "--passes", "literals")
        for visible in ("'A'", "L'B'", 'u"AB"', 'U"BC"', 'u8"CD"'):
            self.assertNotIn(visible, text)
        self.assertRegex(text, r"'(?:\\[0-7]{3}|\\x[0-9a-f]{2})'_id")
        self.assertRegex(text, r'"(?:\\[0-7]{3}|\\x[0-9a-f]{2}){2}"_size')
        self.assertNotIn("'X'_id", text)
        self.assertNotIn('"AB"_size', text)
        self.assertIn(r"'\x42'", text)
        self.compare(expected=b"A 66 66 67 CD\n")

    def test_simple_escape_literals_are_obfuscated(self):
        text = self.transform(r'''
            int main() {
                const char* text = "\n\t\\\"?";
                const char tab = '\t';
                return text[0] != '\n' || text[1] != '\t' || text[2] != '\\' ||
                       text[3] != '"' || tab != '\t';
            }
        ''', "--passes", "literals", "--seed", "1")
        self.assertRegex(text, r'"(?:\\[0-7]{3}|\\x[0-9a-f]{2}){5}"')
        self.assertRegex(text, r"'(?:\\[0-7]{3}|\\x[0-9a-f]{2})'")
        self.assertNotIn(r'"\n\t\\\"?"', text)
        second = self.root / "second.cpp"
        self.invoke("obfuscate", self.original, second, "--passes", "literals", "--seed", "2")
        self.assertNotEqual(text, second.read_text(encoding="utf-8"))
        self.compare()

    def test_unevaluated_strings_are_preserved(self):
        text = self.transform(r'''
            extern "C" void api(int);
            [[deprecated("old entry")]] void old_api();
            static_assert(sizeof("live") == 5, "first " "second");
            int main() {
                static_assert(1 == 1, R"(raw text)" " message");
                const char* label = "runtime";
                return label[0] != 'r';
            }
        ''', "--passes", "literals", "--std", "c++23")
        self.assertIn('extern "C"', text)
        self.assertIn('"old entry"', text)
        self.assertIn('"first " "second"', text)
        self.assertIn('R"(raw text)" " message"', text)
        self.assertNotIn('"runtime"', text)
        self.compare("-std=c++23")

    def test_cxx23_size_literals(self):
        text = self.transform(r'''
            #include <type_traits>
            static_assert(std::is_same_v<decltype(987uz), decltype(sizeof(int))>);
            static_assert(std::is_signed_v<decltype(654Z)>);
            static_assert(std::is_same_v<decltype(0Zu), decltype(sizeof(int))>);
            int main() { int* empty = 0uz; return empty != nullptr || 42zu != 0b101010UZ; }
        ''', "--std", "c++23", "--passes", "literals", "--seed", "8")
        for token in ("987uz", "654Z", "42zu", "0b101010UZ"):
            self.assertNotIn(token, text)
        self.assertIn("0x0uz", text)
        self.assertIn("0x0Zu", text)
        self.compare("-std=c++23")

    def test_compact_preserves_token_boundaries_and_preprocessing(self):
        source = textwrap.dedent(r'''
            // SPDX-License-Identifier: MIT
            #include <cstdio>
            #define TEXT(x)    #x
            #define OFFSET(x)  \
                ((x)  +   1)
            #if 0
                ignored    x   ++  y
            #endif
            int main() {
                int   x   =   3;
                int * p = &x;
                int y = (x + +x) + (x - -x) + 0x1e + 2;
                y  +=  12 / *p;
                y  +=  OFFSET(  x  );
                auto s = R"raw(a    b)raw";
                std::printf("%d %s %s\n", y, TEXT(x   +   +x), s);
            }
        ''').strip().replace("\n", "\r\n")
        raw = b"\xef\xbb\xbf" + (source + "\r\n").encode()
        text = self.transform(raw, "--passes", "comments", "--compact")
        self.assertTrue(text.startswith("\ufeff// SPDX-License-Identifier: MIT\r\n"))
        self.assertEqual(text.count("\r\n"), raw.count(b"\r\n"))
        self.assertIn("int x=3;", text)
        self.assertIn("0x1e +", text)
        self.assertIn("/ *p", text)
        self.assertIn("TEXT(x   +   +x)", text)
        self.assertIn("#define TEXT(x)    #x", text)
        self.assertIn("((x)  +   1)", text)
        self.assertIn("ignored    x   ++  y", text)
        self.assertIn('R"raw(a    b)raw"', text)
        self.compare(expected=b"52 x + +x a    b\n")

    def test_compact_generated_routes_and_statistics(self):
        original = "int main(){int x = 1; for(int i=0;i<3;i++) x *= 2; return x-8;}\n"
        standard = self.transform(original, "--seed", "23", "--cfg-depth", "16")
        compact = self.root / "packed.cpp"
        stats = self.invoke("obfuscate", self.original, compact, "--compact", "--seed", "23",
                            "--cfg-depth", "16")
        data = compact.read_bytes()
        self.assertLess(len(data), len(standard))
        self.assertIn(f"压缩空白 {len(standard) - len(data)} 字节", stats)
        self.assertEqual(data.count(b"case "), standard.count("case "))
        self.assertEqual(self.compile_and_run(compact, "-O2"), (0, b"", b""))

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

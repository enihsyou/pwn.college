import tempfile
import unittest
from pathlib import Path

from scripts import add_canary


class AddCanaryTests(unittest.TestCase):
    def test_inserts_directly_below_url_comment(self) -> None:
        original = (
            "# Misc - Ping-1\n"
            "# https://pwn.college/dojo/misc/ping-1\n"
            "\n"
            "echo hi\n"
        )
        expected = (
            "# Misc - Ping-1\n"
            "# https://pwn.college/dojo/misc/ping-1\n"
            f"# {add_canary.CANARY_NOTE}\n"
            f"# {add_canary.CANARY_LINE}\n"
            "\n"
            "echo hi\n"
        )
        self.assertEqual(add_canary.insert_canary(original, "#"), expected)
        self.assertEqual(add_canary.insert_canary(expected, "#"), expected)

    def test_inserts_c_style_below_url_comment_before_build_comment(self) -> None:
        original = (
            "// Module - Level\n"
            "// https://pwn.college/dojo/mod/level\n"
            "// gcc -o flag flag.c\n"
            "#define _GNU_SOURCE\n"
        )
        expected = (
            "// Module - Level\n"
            "// https://pwn.college/dojo/mod/level\n"
            f"// {add_canary.CANARY_NOTE}\n"
            f"// {add_canary.CANARY_LINE}\n"
            "// gcc -o flag flag.c\n"
            "#define _GNU_SOURCE\n"
        )
        self.assertEqual(add_canary.insert_canary(original, "//"), expected)

    def test_preserves_shebang_on_first_line(self) -> None:
        original = "#!/usr/bin/env python3\nimport sys\n"
        expected = (
            "#!/usr/bin/env python3\n"
            f"# {add_canary.CANARY_NOTE}\n"
            f"# {add_canary.CANARY_LINE}\n"
            "\n"
            "import sys\n"
        )
        self.assertEqual(add_canary.insert_canary(original, "#"), expected)

    def test_ignores_urls_inside_docstring(self) -> None:
        original = (
            "# Simon Sed\n"
            "def f():\n"
            '    """GET https://pwn.college/api/v1/users"""\n'
        )
        expected = (
            "# Simon Sed\n"
            f"# {add_canary.CANARY_NOTE}\n"
            f"# {add_canary.CANARY_LINE}\n"
            "def f():\n"
            '    """GET https://pwn.college/api/v1/users"""\n'
        )
        self.assertEqual(add_canary.insert_canary(original, "#"), expected)

    def test_inserts_at_top_when_no_header_exists(self) -> None:
        original = "import re\n"
        expected = (
            f"# {add_canary.CANARY_NOTE}\n"
            f"# {add_canary.CANARY_LINE}\n"
            "\n"
            "import re\n"
        )
        self.assertEqual(add_canary.insert_canary(original, "#"), expected)

    def test_process_solutions_skips_unsupported_files_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            py_file = root / "flag.py"
            h_file = root / "header.h"
            py_file.write_text(
                "# Mod - Chal\n# https://pwn.college/d/m/c\n\npass\n",
                encoding="utf-8",
            )
            h_file.write_text("struct x { int a; };\n", encoding="utf-8")

            first = add_canary.process_solutions(root)
            self.assertEqual(first, [py_file])
            self.assertIn(add_canary.CANARY_GUID, py_file.read_text(encoding="utf-8"))
            self.assertEqual(h_file.read_text(encoding="utf-8"), "struct x { int a; };\n")

            second = add_canary.process_solutions(root)
            self.assertEqual(second, [])


if __name__ == "__main__":
    unittest.main()

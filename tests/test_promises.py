"""The promises of docs/SECURITY-MODEL.md, checked on the source of every module: no network, and nothing is run."""

import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES = sorted((ROOT / "skillaudit").glob("*.py"))
# Everything the scanner imports. A new name here is a decision: it must not open a connection or start a program.
# urllib.parse only takes addresses apart, and pickletools lists what a pickle would do without doing it.
ALLOWED = set("""__future__ argparse ast base64 binascii bisect bz2 codecs collections ctypes dataclasses datetime fnmatch
    functools gzip hashlib html io ipaddress itertools json lzma math os pickletools pkgutil posixpath re stat statistics sys
    tarfile time traceback typing unicodedata urllib.parse warnings zipfile zlib""".split())
RUNS = {"eval", "exec", "compile", "os.system", "os.popen", "os.startfile", "os.fork", "os.forkpty", "os.posix_spawn",
        "os.posix_spawnp"}


class Promises(unittest.TestCase):
    def calls(self):
        for path in MODULES:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Call):
                    yield "%s:%d" % (path.name, node.lineno), ast.unparse(node.func), node

    def test_only_known_standard_modules_are_imported(self):
        self.assertGreater(len(MODULES), 20)
        for path in MODULES:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                    [node.module] if isinstance(node, ast.ImportFrom) and not node.level else []
                for name in names:
                    self.assertIn(name, ALLOWED, "%s imports %s" % (path.name, name))

    def test_nothing_is_run_or_unpacked_to_disk(self):
        for where, name, node in self.calls():
            self.assertNotIn(name, RUNS, where)
            self.assertFalse(name.startswith(("os.exec", "os.spawn")), where)
            if name != "iocs.extract":  # finds addresses in a text
                self.assertNotIn(name.rsplit(".", 1)[-1], {"extractall", "extract"}, where)
            if name == "__import__":
                self.assertEqual("io", ast.literal_eval(node.args[0]), where)


if __name__ == "__main__":
    unittest.main()

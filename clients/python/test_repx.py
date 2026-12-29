"""Tests for the Python client: python3 test_repx.py REPX FIXTURES_DIR."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from repx import Repx, RepxError  # noqa: E402

REPX = sys.argv[1] if len(sys.argv) > 1 else "repx"
FIX = sys.argv[2] if len(sys.argv) > 2 else "."


class ClientTest(unittest.TestCase):
    def setUp(self):
        # Keep this test's names apart from anyone's own.
        self.home = tempfile.mkdtemp()
        os.environ["REPX_WORKSPACES"] = os.path.join(self.home, "ws")
        os.environ["REPX_PROJECTS"] = os.path.join(self.home, "projects")
        os.environ["REPX_SETTINGS"] = os.path.join(self.home, "settings.json")

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def test_functions_decompile_and_rename(self):
        with Repx(os.path.join(FIX, "types_x64.o"), repx=REPX) as r:
            names = [f["name"] for f in r.functions()]
            self.assertIn("conn_fd", names)
            self.assertIn("return", r.decompile(r.locate("conn_fd")))
            r.rename("0x400000", "descriptor")
            self.assertEqual(r.locate("descriptor"), "0x400000")
            # Any request works as a method.
            x = r.xrefs(addr="0x400000")
            self.assertIn("rows", x)
        # Kept with the file: a new session sees the name.
        with Repx(os.path.join(FIX, "types_x64.o"), repx=REPX) as r:
            self.assertIn("descriptor", [f["name"] for f in r.functions()])

    def test_errors_raise(self):
        with Repx(os.path.join(FIX, "types_x64.o"), repx=REPX) as r:
            with self.assertRaises(RepxError):
                r.call("rename", addr="0x400000", name="not a name!")
            with self.assertRaises(RepxError):
                r.call("no-such-request")

    def test_classes_from_a_cpp_library(self):
        with Repx(os.path.join(FIX, "libzoo_x86_64.so"), repx=REPX) as r:
            self.assertEqual(len(r.classes()), 11)


if __name__ == "__main__":
    unittest.main(argv=sys.argv[:1], verbosity=1)

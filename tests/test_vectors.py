"""Run from the repo root: python3 -m unittest discover tests"""
import json
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from phrase_to_password import make_password


def pythonista_make_password():
    """Load the Pythonista file with stand-ins for its iOS-only modules."""
    names = ("ui", "clipboard", "console")
    fakes = {name: mock.MagicMock() for name in names}
    fakes["ui"].View = object
    with mock.patch.dict(sys.modules, fakes):
        import phrase_to_password_pythonista as app
    return app.make_password


class Vectors(unittest.TestCase):
    def check(self, function):
        for v in json.loads((ROOT / "tests/vectors.json").read_text("utf-8")):
            with self.subTest(phrase=v["phrase"]):
                password, _ = function(v["phrase"], v["code"], v["site"], v["len"], v["sym"], v["ver"])
                self.assertEqual(password, v["password"])

    def test_script(self):
        self.check(make_password)

    def test_pythonista(self):
        self.check(pythonista_make_password())


if __name__ == "__main__":
    unittest.main()

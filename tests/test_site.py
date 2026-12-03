import importlib.util
import json
import pathlib
import re
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("site_build", ROOT / "site" / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)

from pqc_doctor import remedies  # noqa: E402


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dest = pathlib.Path(cls.tmp.name) / "_site"
        cls.files = build.build(cls.dest)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_only_verified_remedies(self):
        kb = remedies.load_all()
        for k, v in kb.items():
            self.assertEqual(f"remedies/{k}.html" in self.files, bool(v.get("verified")), k)
        index = (self.dest / "remedies/index.html").read_text()
        self.assertNotIn("iis.html", index)

    def test_csp_and_no_inline_code(self):
        for f in self.files:
            if not f.endswith(".html"):
                continue
            s = (self.dest / f).read_text()
            self.assertIn("connect-src 'none'", s, f)
            self.assertNotRegex(s, r"<script(?![^>]*\bsrc=)", f)
            self.assertNotIn("<style", s, f)
            self.assertNotRegex(s, r"\son[a-z]+=", f)
            self.assertNotRegex(s, r"\sstyle=", f)

    def test_relative_links_resolve(self):
        for f in self.files:
            if not f.endswith(".html"):
                continue
            base = (self.dest / f).parent
            text = (self.dest / f).read_text()
            ids = set(re.findall(r"\sid=['\"]([^'\"]+)['\"]", text))
            for href in re.findall(r"(?:href|src)=['\"]([^'\"]+)['\"]", text):
                if href.startswith("https://"):
                    continue
                if href.startswith("#"):
                    self.assertIn(href[1:], ids, f"{f} -> {href}")
                    continue
                self.assertTrue((base / href.split("#", 1)[0]).resolve().is_file(), f"{f} -> {href}")

    def test_sample_is_report(self):
        s = (self.dest / "sample.js").read_text()
        env = json.loads(s[s.index("=") + 1:].rstrip().rstrip(";"))
        self.assertTrue(env["schema"].startswith("pqc-doctor/"))
        self.assertTrue(env["results"])

    def test_viewer_has_no_html_sinks(self):
        js = (ROOT / "site" / "viewer.js").read_text()
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "fetch(", "XMLHttpRequest"):
            self.assertNotIn(sink, js)


if __name__ == "__main__":
    unittest.main()

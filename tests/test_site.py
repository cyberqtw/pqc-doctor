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
        self.assertIn("iis.html", index)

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

    def test_english_site_mirrors_chinese(self):
        zh = {f for f in self.files if f.endswith(".html") and not f.startswith("en/")}
        en = {f[3:] for f in self.files if f.startswith("en/") and f.endswith(".html")}
        self.assertEqual(zh, en)
        cjk = re.compile(r"[\u3000-\u30ff\u4e00-\u9fff\uff00-\uffef]")
        for f in en:
            s = (self.dest / "en" / f).read_text()
            self.assertIn("<html lang='en'>", s, f)
            # 唯一允許的中文是切換回中文版的連結
            s = s.replace(">中文</a>", "></a>")
            self.assertFalse(cjk.findall(s), f)
            self.assertIn(f"href='../{'../' * f.count('/')}{f}'", s, f)
        for f in zh:
            s = (self.dest / f).read_text()
            self.assertIn(f"href='{'../' * f.count('/')}en/{f}'", s, f)
        js = (self.dest / "strings-en.js").read_text()
        self.assertFalse(cjk.findall(js))
        self.assertIn("strings-en.js", (self.dest / "en/viewer.html").read_text())

    def test_sample_has_english_fields(self):
        env = json.loads((ROOT / "site" / "sample.json").read_text())
        for r in env["results"]:
            for f in r["verdict"]["findings"]:
                self.assertTrue(f.get("msg_en"), f["code"])
            self.assertIn("non_cnsa_en", r["verdict"]["inventory"])

    def test_mcp_and_guidance_pages(self):
        for prefix in ("", "en/"):
            mcp = (self.dest / prefix / "mcp.html").read_text()
            self.assertIn("ghcr.io/cyberqtw/pqc-doctor:latest", mcp)
            self.assertIn("claude mcp add pqc-doctor", mcp)
            self.assertIn('"mcpServers": {', mcp)  # format 跳脫的大括號要還原
            g = (self.dest / prefix / "guidance.html").read_text()
            for anchor in ('id="nsa"', 'id="adi"', 'id="fsc"', 'id="gaps"'):
                self.assertIn(anchor, g)
            self.assertEqual(g.count("<tr><td>"), 6 + 5 + 7)  # NSA 六步、數產署五列、金管會七列
            for page in ("index.html", "viewer.html"):
                nav = (self.dest / prefix / page).read_text()
                self.assertIn("href='guidance.html'", nav)
                self.assertIn("href='mcp.html'", nav)

    def test_canonical(self):
        root = "https://cyberqtw.github.io/pqc-doctor/"
        for path, pub in (("index.html", ""), ("mcp.html", "mcp.html"), ("remedies/index.html", "remedies/"),
                          ("remedies/nginx.html", "remedies/nginx.html")):
            for prefix in ("", "en/"):
                p = (self.dest / prefix / path).read_text()
                self.assertIn(f"<link rel='canonical' href='{root}{prefix}{pub}'>", p)
                self.assertIn(f"hreflang='zh-Hant' href='{root}{pub}'", p)
                self.assertIn(f"hreflang='en' href='{root}en/{pub}'", p)

    def test_header_logo(self):
        """專案網站與線上版共用深色頁首；logo 是專案自己的 SVG，不含品牌素材。"""
        self.assertTrue((self.dest / "logo.svg").is_file())
        self.assertNotIn("CyberQ", (self.dest / "logo.svg").read_text())
        for path, asset in (("index.html", ""), ("remedies/nginx.html", "../"), ("en/mcp.html", "../"), ("en/remedies/nginx.html", "../../")):
            p = (self.dest / path).read_text()
            self.assertIn(f"<header class='top'><div class='wrap'><a class='brand'", p)
            self.assertIn(f"<img src='{asset}logo.svg'", p)
            self.assertIn(f"<link rel='icon' href='{asset}logo.svg'", p)
        self.assertIn("href='mcp.html' aria-current='page'", (self.dest / "mcp.html").read_text())
        self.assertIn(".top{background:#0b0f14", (self.dest / "site.css").read_text())

    def test_viewer_has_no_html_sinks(self):
        js = (ROOT / "site" / "viewer.js").read_text()
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "fetch(", "XMLHttpRequest"):
            self.assertNotIn(sink, js)


if __name__ == "__main__":
    unittest.main()

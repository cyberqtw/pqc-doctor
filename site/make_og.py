"""產生公開模式的社群預覽圖（og:image，1200×630 PNG）。

用法：python3 site/make_og.py <logo 圖檔> <輸出 og.png> [--host pqc.example.com] [--brand 名稱]

只在部署前執行一次，需要 Pillow 與 Noto Sans CJK 字型；pqc-doctor 執行期不依賴 Pillow。
logo 與輸出檔屬於部署端的品牌素材，不放進 repo，執行時以 serve --brand-dir 指定所在目錄。
"""

import argparse
import pathlib

from PIL import Image, ImageDraw, ImageFont

W, H = 1200, 630
FONT_DIRS = ["/usr/share/fonts/opentype/noto", "/usr/share/fonts/noto-cjk", "/usr/share/fonts/google-noto-cjk"]


def font(weight, size):
    for d in FONT_DIRS:
        p = pathlib.Path(d) / f"NotoSansCJK-{weight}.ttc"
        if p.exists():
            for idx in range(10):
                try:
                    f = ImageFont.truetype(str(p), size, index=idx)
                except OSError:
                    break
                if f.getname()[0].endswith(" TC"):
                    return f
    raise SystemExit("找不到 Noto Sans CJK TC 字型")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("logo")
    ap.add_argument("out")
    ap.add_argument("--host", default="pqc.cyberq.tw")
    ap.add_argument("--brand", default="")
    a = ap.parse_args()

    img = Image.new("RGB", (W, H), "#0b0f14")
    d = ImageDraw.Draw(img)
    # 由左到右稍微變亮的底色，與網頁頁首同色系
    for x in range(W):
        k = x / W
        d.line([(x, 0), (x, H)], fill=(int(11 + 8 * k), int(15 + 12 * k), int(20 + 16 * k)))
    d.rectangle([0, H - 8, W, H], fill="#22b8d8")

    logo = Image.open(a.logo).convert("RGB").resize((400, 400), Image.LANCZOS)
    mask = Image.new("L", logo.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, 399, 399], radius=36, fill=255)
    img.paste(logo, (70, 107), mask)

    x = 530
    d.text((x, 120), "PQC 檢測", font=font("Bold", 92), fill="#ffffff")
    d.text((x, 235), "PQC Check", font=font("Bold", 56), fill="#5fd4ee")
    d.text((x, 330), "網站支援後量子加密了嗎？", font=font("Regular", 38), fill="#e6edf3")
    d.text((x, 384), "Is your website post-quantum ready?", font=font("Regular", 31), fill="#9fb3c8")
    d.text((x, 470), "ML-KEM · CNSA 2.0 · 修補建議 Remediation", font=font("Regular", 26), fill="#9fb3c8")
    foot = a.host + (f"  ·  {a.brand}" if a.brand else "")
    d.text((x, 530), foot, font=font("Bold", 30), fill="#5fd4ee")
    img.save(a.out, "PNG", optimize=True)
    print(a.out, pathlib.Path(a.out).stat().st_size, "bytes")


if __name__ == "__main__":
    main()

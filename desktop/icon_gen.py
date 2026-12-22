"""Generate crisp multi-size app icon (desktop/assets/app.ico) for DeepSeek-Colab Desktop."""
import os
from PIL import Image, ImageDraw

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'assets')
OUT_ICO = os.path.join(OUT_DIR, 'app.ico')


def draw_icon(size=256, accent=(29, 78, 216, 255), bg=(20, 27, 36, 255)):
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = int(size * 0.08)
    radius = int(size * 0.22)
    d.rounded_rectangle([pad, pad, size - pad, size - pad], radius=radius, fill=bg)
    # Geometric GPU/node glyph
    m = int(size * 0.26)
    s = size - 2 * m
    d.rounded_rectangle([m, m, m + s, m + s], radius=int(size * 0.08), outline=(232, 238, 245, 255), width=max(2, int(size * 0.06)))
    c = size // 2
    r = int(size * 0.12)
    d.ellipse([c - r, c - r, c + r, c + r], fill=accent)
    # Status dot
    dr = int(size * 0.075)
    dx, dy = int(size * 0.76), int(size * 0.24)
    d.ellipse([dx - dr, dy - dr, dx + dr, dy + dr], fill=(52, 211, 153, 255))
    return img


def generate_ico(path=OUT_ICO):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    base = draw_icon(256)
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    base.save(path, format='ICO', sizes=sizes)
    return path


if __name__ == '__main__':
    print('generated', generate_ico())

"""Generate crisp multi-size Precision Optical Reticle icon (desktop/assets/app.ico)."""
import os
from PIL import Image, ImageDraw

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'assets')
OUT_ICO = os.path.join(OUT_DIR, 'app.ico')
ICON_SIZES = [(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48), (64, 64), (128, 128), (256, 256)]


def draw_icon(size=256, core_color=(255, 255, 255, 255), status_color=None, bg=(20, 27, 36, 255)):
    """Render Precision Optical Reticle matching ui/index.html .brand-mark with 4x supersampling."""
    scale = max(256, int(size) * 4)
    img = Image.new('RGBA', (scale, scale), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    pad = round(scale * 0.04)
    radius = round(scale * 0.22)
    border_w = max(2, round(scale * 0.025))
    d.rounded_rectangle(
        [pad, pad, scale - pad, scale - pad],
        radius=radius,
        fill=bg,
        outline=(51, 65, 85, 255),
        width=border_w,
    )

    c = scale / 2.0
    stroke = max(4, round(scale * 0.082))
    ring_col = (248, 250, 252, 255)

    # Outer reticle ring
    r_ring = scale * 0.24
    d.ellipse(
        [round(c - r_ring), round(c - r_ring), round(c + r_ring), round(c + r_ring)],
        outline=ring_col,
        width=stroke,
    )

    # 4 cardinal crosshair ticks (top, bottom, left, right)
    t_out = scale * 0.125
    t_in = scale * 0.265
    half_s = stroke / 2.0
    ticks = (
        (c - half_s, t_out, c + half_s, t_in),
        (c - half_s, scale - t_in, c + half_s, scale - t_out),
        (t_out, c - half_s, t_in, c + half_s),
        (scale - t_in, c - half_s, scale - t_out, c + half_s),
    )
    for box in ticks:
        d.rounded_rectangle(
            [round(box[0]), round(box[1]), round(box[2]), round(box[3])],
            radius=max(1, round(half_s)),
            fill=ring_col,
        )

    # Center optical core
    r_core = scale * 0.088
    d.ellipse(
        [round(c - r_core), round(c - r_core), round(c + r_core), round(c + r_core)],
        fill=core_color,
    )

    # Optional bottom-right live status pip (for system tray icon)
    if status_color is not None:
        px = scale * 0.79
        py = scale * 0.79
        r_halo = scale * 0.20
        r_dot = scale * 0.145
        d.ellipse([round(px - r_halo), round(py - r_halo), round(px + r_halo), round(py + r_halo)], fill=bg)
        d.ellipse([round(px - r_dot), round(py - r_dot), round(px + r_dot), round(py + r_dot)], fill=status_color)

    if img.size != (size, size):
        img = img.resize((size, size), Image.Resampling.LANCZOS)
    return img


def generate_ico(path=OUT_ICO, sizes=ICON_SIZES):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    frames = [draw_icon(sz[0]) for sz in sorted(sizes, key=lambda x: x[0], reverse=True)]
    frames[0].save(path, format='ICO', sizes=sizes, append_images=frames[1:])
    return path


if __name__ == '__main__':
    print('generated', generate_ico())

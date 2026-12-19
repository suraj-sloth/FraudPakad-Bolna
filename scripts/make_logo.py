"""Draw the FraudPakad "FP" shield logo and write every icon the web and Android apps use.

One geometry (a 512x512 grid), drawn three ways:
  - SVG for the website (logo + favicon)
  - PNG with Pillow (PWA icons, push badge, Android launcher fallbacks), 4x supersampled for smooth edges
  - Android vector drawables (adaptive launcher icon, monochrome notification icon, in-app logo)

Run:  uv run --with pillow python scripts/make_logo.py
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "android/app/src/main/res"
STATIC = ROOT / "static"

RED = "#C62828"
DARK = "#0F1115"
WHITE = "#FFFFFF"

# Shield, then the letters. Commands: M/L (x y), C (x1 y1 x2 y2 x y), Z.
SHIELD = [("M", 256, 24), ("L", 456, 92), ("L", 456, 232), ("C", 456, 360, 372, 446, 256, 490),
          ("C", 140, 446, 56, 360, 56, 232), ("L", 56, 92), ("Z",)]
F = [("M", 130, 150), ("L", 242, 150), ("L", 242, 194), ("L", 176, 194), ("L", 176, 240), ("L", 228, 240),
     ("L", 228, 282), ("L", 176, 282), ("L", 176, 370), ("L", 130, 370), ("Z",)]
P_OUTER = [("M", 260, 150), ("L", 352, 150), ("L", 382, 180), ("L", 382, 260), ("L", 352, 290), ("L", 306, 290),
           ("L", 306, 370), ("L", 260, 370), ("Z",)]
P_HOLE = [("M", 306, 190), ("L", 332, 190), ("L", 342, 200), ("L", 342, 240), ("L", 332, 250), ("L", 306, 250), ("Z",)]
LETTERS = [F, P_OUTER, P_HOLE]


def path_d(*shapes) -> str:
    out = []
    for shape in shapes:
        for cmd, *nums in shape:
            out.append(cmd + " ".join(f"{n:g}" for n in nums))
    return "".join(out)


def polygon(shape, scale: float, dx: float = 0, dy: float = 0, steps: int = 32) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for cmd, *n in shape:
        if cmd in "ML":
            pts.append((n[0], n[1]))
        elif cmd == "C":
            x0, y0 = pts[-1]
            for i in range(1, steps + 1):
                t = i / steps
                a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t ** 2, t ** 3
                pts.append((a * x0 + b * n[0] + c * n[2] + d * n[4], a * y0 + b * n[1] + c * n[3] + d * n[5]))
    return [(x * scale + dx, y * scale + dy) for x, y in pts]


def draw_logo(size: int, background: str | None, logo_scale: float, mono: bool = False) -> Image.Image:
    """Logo centred on a square. mono: a white shield with the letters cut out (notification badge)."""
    ss = 4
    big = size * ss
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    if background:
        d.rounded_rectangle([0, 0, big - 1, big - 1], radius=int(big * 0.22), fill=background)
    s = big / 512 * logo_scale
    off = (big - 512 * s) / 2
    clear = (0, 0, 0, 0)
    d.polygon(polygon(SHIELD, s, off, off), fill=WHITE if mono else RED)
    letter = clear if mono else WHITE
    d.polygon(polygon(F, s, off, off), fill=letter)
    d.polygon(polygon(P_OUTER, s, off, off), fill=letter)
    d.polygon(polygon(P_HOLE, s, off, off), fill=WHITE if mono else RED)
    return img.resize((size, size), Image.LANCZOS)


def svg(background: bool) -> str:
    bg = f'<rect width="512" height="512" rx="112" fill="{DARK}"/>' if background else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">{bg}'
            f'<path fill="{RED}" d="{path_d(SHIELD)}"/>'
            f'<path fill="{WHITE}" fill-rule="evenodd" d="{path_d(F, P_OUTER, P_HOLE)}"/></svg>\n')


def vector(paths: str, size_dp: int, viewport: int, group: str = "") -> str:
    inner = f"<group {group}>{paths}</group>" if group else paths
    return (f'<vector xmlns:android="http://schemas.android.com/apk/res/android"\n'
            f'    android:width="{size_dp}dp" android:height="{size_dp}dp"\n'
            f'    android:viewportWidth="{viewport}" android:viewportHeight="{viewport}">\n    {inner}\n</vector>\n')


def main() -> None:
    STATIC.mkdir(exist_ok=True)
    (STATIC / "logo.svg").write_text(svg(background=False))
    (STATIC / "favicon.svg").write_text(svg(background=False))
    draw_logo(192, DARK, 0.74).save(STATIC / "icon-192.png")
    draw_logo(512, DARK, 0.74).save(STATIC / "icon-512.png")
    draw_logo(180, DARK, 0.74).save(STATIC / "apple-touch-icon.png")
    draw_logo(32, None, 1.0).save(STATIC / "favicon-32.png")
    draw_logo(96, None, 1.0, mono=True).save(STATIC / "badge-96.png")

    # Android launcher: PNG fallbacks + adaptive icon (dark background, logo inside the 66dp safe zone)
    for density, px in {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}.items():
        folder = RES / f"mipmap-{density}"
        folder.mkdir(parents=True, exist_ok=True)
        draw_logo(px, DARK, 0.74).save(folder / "ic_launcher.png")
    (RES / "drawable").mkdir(parents=True, exist_ok=True)
    (RES / "values").mkdir(parents=True, exist_ok=True)
    (RES / "mipmap-anydpi-v26").mkdir(parents=True, exist_ok=True)
    colour = (f'<path android:fillColor="{RED}" android:pathData="{path_d(SHIELD)}"/>'
              f'<path android:fillColor="{WHITE}" android:fillType="evenOdd" android:pathData="{path_d(F, P_OUTER, P_HOLE)}"/>')
    cutout = f'<path android:fillColor="#FFFFFFFF" android:fillType="evenOdd" android:pathData="{path_d(SHIELD, F, P_OUTER, P_HOLE)}"/>'
    centre = 'android:translateX="176" android:translateY="176"'  # 512 logo centred in an 864 viewport = 64dp of 108dp
    (RES / "drawable/ic_launcher_foreground.xml").write_text(vector(colour, 108, 864, centre))
    (RES / "drawable/ic_launcher_monochrome.xml").write_text(vector(cutout, 108, 864, centre))
    (RES / "drawable/ic_stat_fp.xml").write_text(vector(cutout, 24, 512))  # status-bar icon: one colour
    (RES / "drawable/ic_logo.xml").write_text(vector(colour, 40, 512))
    (RES / "values/ic_launcher_background.xml").write_text(
        f'<?xml version="1.0" encoding="utf-8"?>\n<resources>\n    <color name="ic_launcher_background">{DARK}</color>\n</resources>\n')
    (RES / "mipmap-anydpi-v26/ic_launcher.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '    <background android:drawable="@color/ic_launcher_background"/>\n'
        '    <foreground android:drawable="@drawable/ic_launcher_foreground"/>\n'
        '    <monochrome android:drawable="@drawable/ic_launcher_monochrome"/>\n'
        '</adaptive-icon>\n')
    print("wrote web icons to static/ and Android icons to", RES.relative_to(ROOT))


if __name__ == "__main__":
    main()

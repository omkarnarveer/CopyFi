"""Generate crisp multi-resolution CopyFi app icons (assets/copyfi.png & assets/copyfi.ico)."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw


def generate_icon(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    size = 512
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded-square gradient background (deep azure -> vibrant teal)
    pad = 24
    radius = 112
    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gpx = grad.load()
    c1 = (10, 132, 255)   # #0A84FF
    c2 = (0, 196, 167)    # #00C4A7
    for y in range(size):
        t_y = y / (size - 1)
        for x in range(size):
            t_x = x / (size - 1)
            t = max(0.0, min(1.0, 0.55 * t_x + 0.45 * t_y))
            r = int(c1[0] * (1 - t) + c2[0] * t)
            g = int(c1[1] * (1 - t) + c2[1] * t)
            b = int(c1[2] * (1 - t) + c2[2] * t)
            gpx[x, y] = (r, g, b, 255)

    mask = Image.new("L", (size, size), 0)
    md = ImageDraw.Draw(mask)
    md.rounded_rectangle([pad, pad, size - pad, size - pad], radius=radius, fill=255)
    img.paste(grad, (0, 0), mask)

    # Subtle inner highlight ring
    draw.rounded_rectangle(
        [pad + 6, pad + 6, size - pad - 6, size - pad - 6],
        radius=radius - 4,
        outline=(255, 255, 255, 65),
        width=5,
    )

    white = (255, 255, 255, 255)
    soft_white = (255, 255, 255, 225)

    # Stylized opposing transfer arrows (Quick Share / CopyFi feel) inside a Wi-Fi halo
    # Outer Wi-Fi arcs top & bottom subtle
    draw.arc([108, 92, 404, 388], start=215, end=325, fill=(255, 255, 255, 165), width=22)

    # Top arrow pointing right
    draw.rounded_rectangle([130, 188, 326, 226], radius=19, fill=white)
    draw.polygon([(310, 150), (392, 207), (310, 264)], fill=white)

    # Bottom arrow pointing left
    draw.rounded_rectangle([186, 288, 382, 326], radius=19, fill=soft_white)
    draw.polygon([(202, 250), (120, 307), (202, 364)], fill=soft_white)

    # Small node dot below (Wi-Fi/LAN anchor)
    draw.ellipse([236, 388, 276, 428], fill=(255, 255, 255, 210))

    png_256 = img.resize((256, 256), Image.Resampling.LANCZOS)
    png_path = out_dir / "copyfi.png"
    ico_path = out_dir / "copyfi.ico"
    png_256.save(png_path, format="PNG")
    img.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"Generated {png_path} and {ico_path}")


if __name__ == "__main__":
    generate_icon(Path(__file__).resolve().parent / "assets")

# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Draw Prohori's sign, a shield with a tick, as the icon files of the programs and installers.

uv run python scripts/make_icons.py
"""

import argparse
from pathlib import Path

from PIL import Image, ImageDraw

FOLDER = Path(__file__).resolve().parents[1] / "packaging" / "icons"
BLUE, WHITE = (31, 111, 235, 255), (255, 255, 255, 255)
#: The same lines as src/prohori/ui/templates/icon.svg.j2, on a field of 32 by 32.
SHIELD = ((16, 2), (28, 7), (28, 16), (27, 21), (24, 25.5), (20.5, 28.3), (16, 30))
TICK = ((10, 16), (14, 20), (22, 11))
SIZE = 1024
WINDOWS_SIZES = [(n, n) for n in (16, 24, 32, 48, 64, 128, 256)]


def draw() -> Image.Image:
    big = SIZE * 2  # drawn larger and made smaller, so that the edges are smooth
    unit = big / 32
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    pen = ImageDraw.Draw(image)
    left = [(32 - x, y) for x, y in reversed(SHIELD)]
    pen.polygon([(x * unit, y * unit) for x, y in (*SHIELD, *left)], fill=BLUE)
    tick = [(x * unit, y * unit) for x, y in TICK]
    pen.line(tick, fill=WHITE, width=round(3 * unit), joint="curve")
    return image.resize((SIZE, SIZE), Image.Resampling.LANCZOS)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=FOLDER)
    folder: Path = parser.parse_args(argv).out
    folder.mkdir(parents=True, exist_ok=True)
    image = draw()
    image.save(folder / "prohori.ico", sizes=WINDOWS_SIZES)
    image.save(folder / "prohori.icns")
    image.resize((256, 256), Image.Resampling.LANCZOS).save(folder / "prohori.png", optimize=True)
    print(folder)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

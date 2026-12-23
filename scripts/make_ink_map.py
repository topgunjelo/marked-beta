"""Rebuild app/ui/assets/branding/wordmark-ink.png, the timing map behind the handwritten launch intro.

The map never touches the approved artwork. Each grey value says when the pen reaches that pixel:
0 is the first touch of the cursive m, 255 is the last edge of the d. At run time the intro shows
the pixels whose time has passed, so a finished intro is the approved wordmark itself.

    python scripts/make_ink_map.py
"""

from __future__ import annotations

from math import hypot
from pathlib import Path

from PIL import Image, ImageFilter

BRANDING = Path(__file__).resolve().parents[1] / "app" / "ui" / "assets" / "branding"
SCALE = 3  # the map is a third of the 2208 x 498 artwork; it only has to place a soft edge
# Centre line of the m in artwork pixels: entry stroke, first stem, two arches, tail into the a.
START = (3, 436)
CURVES = [((62, 436), (92, 372), (128, 290)), ((150, 238), (166, 180), (187, 180)),
          ((206, 184), (112, 380), (88, 458)), ((132, 330), (214, 174), (288, 174)),
          ((372, 176), (286, 350), (250, 458)), ((300, 320), (372, 176), (448, 176)),
          ((544, 180), (424, 380), (424, 428)), ((424, 496), (500, 480), (522, 455)),
          ((544, 430), (556, 405), (584, 384))]
LETTERS_X = 560  # from here on the pen sweeps the upright letters at the same speed
SLANT = 0.3  # and keeps the lean of the m while it does
NIB = 9  # how far ahead of its centre the pen inks, in artwork pixels
WET = 3  # blur, in map pixels, so that one stroke swells into the next instead of leaving a step


def pen_points(steps: int = 90) -> list[tuple[float, float, float]]:
    """(distance travelled, x, y) along the centre line."""
    points, length, (x0, y0) = [(0.0, *START)], 0.0, START
    last = START
    for (x1, y1), (x2, y2), (x3, y3) in CURVES:
        for i in range(1, steps + 1):
            t = i / steps
            a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t * t, t ** 3
            x, y = a * x0 + b * x1 + c * x2 + d * x3, a * y0 + b * y1 + c * y2 + d * y3
            length += hypot(x - last[0], y - last[1])
            points.append((length, x, y))
            last = (x, y)
        x0, y0 = x3, y3
    return points


def main() -> None:
    with Image.open(BRANDING / "wordmark-black.png") as art:
        width, height = art.size
    points = pen_points()
    m_length = points[-1][0]
    total = m_length + (width - LETTERS_X) + SLANT * height
    out = Image.new("L", (width // SCALE, height // SCALE))
    pixels = out.load()
    for row in range(out.height):
        y = (row + 0.5) * SCALE
        for col in range(out.width):
            x = (col + 0.5) * SCALE
            swept = m_length + max(0.0, x - LETTERS_X) + SLANT * (height - y)
            when = swept
            if x < LETTERS_X + 40:  # the pen owns the m and the join; the sweep owns the rest
                distances = [(hypot(x - px, y - py), at) for at, px, py in points]
                nearest = min(distances)[0]
                if x < LETTERS_X or nearest < 40:
                    when = next(at for distance, at in distances if distance <= nearest + NIB)
            pixels[col, row] = min(255, round(255 * when / total))
    out = out.filter(ImageFilter.GaussianBlur(WET))
    out.save(BRANDING / "wordmark-ink.png", optimize=True)
    print(f"wordmark-ink.png {out.size[0]} x {out.size[1]}, the m takes {m_length / total:.0%} of the gesture")


if __name__ == "__main__":
    main()

"""Render the AnqiDock package glyph. This is not used by the web UI."""

import math
import struct
import zlib
from pathlib import Path

SIZE = 96
POINTS = [
    (12, 65),
    (29, 39),
    (32, 36),
    (36, 35),
    (39, 36),
    (42, 39),
    (50, 53),
    (53, 56),
    (57, 57),
    (61, 56),
    (64, 53),
    (83, 26),
]


def block(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def pixel(x, y):
    distance = math.hypot(max(0, abs(x - 48) - 25), max(0, abs(y - 48) - 25))
    alpha = round(255 * max(0, min(1, 22.5 - distance)))
    ink = 0
    for (x0, y0), (x1, y1) in zip(POINTS, POINTS[1:]):
        dx, dy = x1 - x0, y1 - y0
        u = max(0, min(1, ((x - x0) * dx + (y - y0) * dy) / (dx * dx + dy * dy)))
        ink = max(ink, min(1, 5 - math.hypot(x - x0 - u * dx, y - y0 - u * dy)))
    return bytes([round(a + (b - a) * ink) for a, b in zip((35, 38, 43), (255, 126, 52))] + [alpha])


def create():
    raw = b"".join(b"\0" + b"".join(pixel(x + 0.5, y + 0.5) for x in range(SIZE)) for y in range(SIZE))
    header = struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + block(b"IHDR", header)
        + block(b"IDAT", zlib.compress(raw, 9))
        + block(b"IEND", b"")
    )


if __name__ == "__main__":
    (Path(__file__).resolve().parents[1] / "anqidock/icon.png").write_bytes(create())

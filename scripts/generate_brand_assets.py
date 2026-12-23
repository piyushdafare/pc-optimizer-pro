#!/usr/bin/env python3
"""Pure Python 3 stdlib brand asset generator for PC Optimizer Pro / ApexOpt.

Generates crisp anti-aliased RGBA PNG icons, a multi-size PNG-in-ICO file, and
vector SVGs preserving the MSIX visual identity (#0D0F12 rounded background,
#0A84FF electric blue lightning bolt, #30D158 green status dot, #F3F4F6 title)
while fixing the legacy clipped "PC Optimiz" wide banner text.

Zero third-party dependencies (stdlib only: argparse, math, pathlib, shutil,
struct, zlib).
"""

from __future__ import annotations

import argparse
import math
import shutil
import struct
import zlib
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

# Brand palette (preserved from legacy MSIX identity)
BG_HEX = "#0D0F12"
BOLT_HEX = "#0A84FF"
DOT_HEX = "#30D158"
TITLE_HEX = "#F3F4F6"
BORDER_HEX = "#1F2630"

BG_RGB = (0x0D, 0x0F, 0x12)
BOLT_RGB = (0x0A, 0x84, 0xFF)
DOT_RGB = (0x30, 0xD1, 0x58)
TITLE_RGB = (0xF3, 0xF4, 0xF6)
BORDER_RGB = (0x1F, 0x26, 0x30)

# Normalized bolt polygon inside a 100x100 square mark box.
# Matches the iconic sleek asymmetric silhouette from Square150x150Logo.png.
BOLT_NORM: List[Tuple[float, float]] = [
    (53.5, 22.0),
    (34.5, 53.5),
    (49.5, 53.5),
    (45.5, 78.5),
    (65.0, 46.5),
    (50.0, 46.5),
]
DOT_CENTER_NORM = (66.5, 65.5)
DOT_RADIUS_NORM = 8.4

ICO_SIZES = (16, 32, 48, 64, 128, 256)
ANDROID_MIPMAPS = (
    ("mipmap-mdpi", 48),
    ("mipmap-hdpi", 72),
    ("mipmap-xhdpi", 96),
    ("mipmap-xxhdpi", 144),
    ("mipmap-xxxhdpi", 192),
)


def _clamp01(x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    return x


def _coverage(sdf: float, aa: float = 0.85) -> float:
    """Convert signed distance (negative inside) to [0, 1] alpha coverage."""
    return _clamp01(0.5 - sdf / (2.0 * aa))


def _sdf_rounded_rect(
    px: float, py: float, cx: float, cy: float, half_w: float, half_h: float, radius: float
) -> float:
    dx = abs(px - cx) - (half_w - radius)
    dy = abs(py - cy) - (half_h - radius)
    outside = math.hypot(max(dx, 0.0), max(dy, 0.0))
    inside = min(max(dx, dy), 0.0)
    return outside + inside - radius


def _sdf_circle(px: float, py: float, cx: float, cy: float, radius: float) -> float:
    return math.hypot(px - cx, py - cy) - radius


def _dist_segment(
    px: float, py: float, ax: float, ay: float, bx: float, by: float
) -> float:
    abx = bx - ax
    aby = by - ay
    denom = abx * abx + aby * aby
    if denom == 0.0:
        return math.hypot(px - ax, py - ay)
    t = _clamp01(((px - ax) * abx + (py - ay) * aby) / denom)
    cx = ax + t * abx
    cy = ay + t * aby
    return math.hypot(px - cx, py - cy)


def _sdf_polygon(px: float, py: float, pts: Sequence[Tuple[float, float]]) -> float:
    """Exact signed distance to a simple closed polygon (negative inside)."""
    n = len(pts)
    min_d = float("inf")
    inside = False
    j = n - 1
    for i in range(n):
        ax, ay = pts[i]
        bx, by = pts[j]
        d = _dist_segment(px, py, ax, ay, bx, by)
        if d < min_d:
            min_d = d
        if ((ay > py) != (by > py)) and (
            px < (bx - ax) * (py - ay) / (by - ay) + ax
        ):
            inside = not inside
        j = i
    return -min_d if inside else min_d


def _blend_over(
    dst_r: float,
    dst_g: float,
    dst_b: float,
    dst_a: float,
    src_rgb: Tuple[int, int, int],
    src_a: float,
) -> Tuple[float, float, float, float]:
    """Porter-Duff source-over compositing with straight-alpha RGB."""
    if src_a <= 0.0:
        return dst_r, dst_g, dst_b, dst_a
    sr, sg, sb = src_rgb
    out_a = src_a + dst_a * (1.0 - src_a)
    if out_a <= 1e-9:
        return 0.0, 0.0, 0.0, 0.0
    out_r = (sr * src_a + dst_r * dst_a * (1.0 - src_a)) / out_a
    out_g = (sg * src_a + dst_g * dst_a * (1.0 - src_a)) / out_a
    out_b = (sb * src_a + dst_b * dst_a * (1.0 - src_a)) / out_a
    return out_r, out_g, out_b, out_a


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_png_rgba(width: int, height: int, rgba_bytes: bytes) -> bytes:
    """Encode raw tightly-packed RGBA8 bytes into a valid PNG byte stream."""
    expected = width * height * 4
    if len(rgba_bytes) != expected:
        raise ValueError(f"Expected {expected} RGBA bytes, got {len(rgba_bytes)}")
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    stride = width * 4
    raw = bytearray((stride + 1) * height)
    for y in range(height):
        dst_off = y * (stride + 1)
        raw[dst_off] = 0  # Filter type 0 (None)
        src_off = y * stride
        raw[dst_off + 1 : dst_off + 1 + stride] = rgba_bytes[src_off : src_off + stride]
    compressed = zlib.compress(bytes(raw), level=9)
    return (
        signature
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def encode_ico_from_pngs(entries: Sequence[Tuple[int, bytes]]) -> bytes:
    """Build a multi-size PNG-in-ICO binary."""
    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    directory = bytearray()
    payloads = bytearray()
    for size, png_data in entries:
        dim = 0 if size >= 256 else size
        directory.extend(
            struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_data), offset)
        )
        payloads.extend(png_data)
        offset += len(png_data)
    return header + bytes(directory) + bytes(payloads)


def _scale_mark(
    ox: float, oy: float, size: float
) -> Tuple[List[Tuple[float, float]], Tuple[float, float], float]:
    bolt = [(ox + x * size / 100.0, oy + y * size / 100.0) for (x, y) in BOLT_NORM]
    dot_c = (
        ox + DOT_CENTER_NORM[0] * size / 100.0,
        oy + DOT_CENTER_NORM[1] * size / 100.0,
    )
    dot_r = DOT_RADIUS_NORM * size / 100.0
    return bolt, dot_c, dot_r


def render_square_icon_png(size: int) -> bytes:
    """Render a square rounded-corner brand icon with analytical SDF anti-aliasing."""
    radius = size * 0.21
    half = size * 0.5
    aa = 0.65 if size <= 48 else 0.75
    border_w = max(0.0, size * 0.014) if size >= 44 else 0.0

    # Slightly zoom the bolt + dot inside small sizes for crisp legibility
    mark_scale = 1.12 if size <= 32 else 1.04
    mark_box = size * mark_scale
    ox = (size - mark_box) * 0.5
    oy = (size - mark_box) * 0.5
    bolt, (dot_cx, dot_cy), dot_r = _scale_mark(ox, oy, mark_box)

    buf = bytearray(size * size * 4)
    idx = 0
    for y in range(size):
        py = y + 0.5
        for x in range(size):
            px = x + 0.5
            rect_sdf = _sdf_rounded_rect(px, py, half, half, half, half, radius)
            bg_a = _coverage(rect_sdf, aa=aa)
            if bg_a <= 0.0:
                idx += 4
                continue

            r, g, b, a = float(BG_RGB[0]), float(BG_RGB[1]), float(BG_RGB[2]), bg_a

            # Subtle inner rim on larger icons for clean separation on dark backgrounds
            if border_w > 0.0:
                rim_sdf = abs(rect_sdf + border_w * 0.5) - border_w * 0.5
                rim_a = _coverage(rim_sdf, aa=0.6) * 0.75 * bg_a
                if rim_a > 0.0:
                    r, g, b, a = _blend_over(r, g, b, a, BORDER_RGB, rim_a)

            bolt_sdf = _sdf_polygon(px, py, bolt)
            bolt_a = _coverage(bolt_sdf, aa=aa) * bg_a
            if bolt_a > 0.0:
                r, g, b, a = _blend_over(r, g, b, a, BOLT_RGB, bolt_a)

            dot_sdf = _sdf_circle(px, py, dot_cx, dot_cy, dot_r)
            dot_a = _coverage(dot_sdf, aa=aa) * bg_a
            if dot_a > 0.0:
                r, g, b, a = _blend_over(r, g, b, a, DOT_RGB, dot_a)

            buf[idx] = int(round(max(0.0, min(255.0, r))))
            buf[idx + 1] = int(round(max(0.0, min(255.0, g))))
            buf[idx + 2] = int(round(max(0.0, min(255.0, b))))
            buf[idx + 3] = int(round(max(0.0, min(255.0, a * 255.0))))
            idx += 4

    return encode_png_rgba(size, size, bytes(buf))


# --- Minimal geometric sans-serif stroke font for crisp raster wide banner ---
# Each glyph is defined in unit em space: y in [0.0 (cap top), 1.0 (baseline)],
# descenders reach ~1.30, x-height top is at 0.30.
# Primitives: ("line", x1, y1, x2, y2) and ("arc", cx, cy, rx, ry, a0_deg, a1_deg)
# or ("poly", [(x, y), ...]).


def _arc_segments(
    cx: float,
    cy: float,
    rx: float,
    ry: float,
    start_deg: float,
    end_deg: float,
    steps: int = 18,
) -> List[Tuple[float, float, float, float]]:
    segs: List[Tuple[float, float, float, float]] = []
    pts = []
    for k in range(steps + 1):
        ang = math.radians(start_deg + (end_deg - start_deg) * (k / steps))
        pts.append((cx + rx * math.cos(ang), cy + ry * math.sin(ang)))
    for k in range(steps):
        segs.append((pts[k][0], pts[k][1], pts[k + 1][0], pts[k + 1][1]))
    return segs


def _build_banner_glyphs() -> dict[str, Tuple[float, List[Tuple[float, float, float, float]]]]:
    """Return glyph advance widths and unit-height line segments."""
    g: dict[str, Tuple[float, List[Tuple[float, float, float, float]]]] = {}

    # Cap height: 0.0 -> 1.0; x-height: 0.30 -> 1.0
    g["P"] = (
        0.58,
        [
            (0.08, 0.0, 0.08, 1.0),
            (0.08, 0.0, 0.34, 0.0),
            (0.08, 0.52, 0.34, 0.52),
        ]
        + _arc_segments(0.34, 0.26, 0.22, 0.26, -90, 90, 16),
    )

    g["C"] = (
        0.64,
        _arc_segments(0.36, 0.50, 0.29, 0.50, 42, 318, 28),
    )

    g["O"] = (
        0.72,
        _arc_segments(0.36, 0.50, 0.30, 0.50, 0, 360, 32),
    )

    g["p"] = (
        0.56,
        [
            (0.08, 0.30, 0.08, 1.28),
        ]
        + _arc_segments(0.31, 0.65, 0.23, 0.35, 0, 360, 26),
    )

    g["t"] = (
        0.38,
        [
            (0.18, 0.08, 0.18, 0.84),
            (0.03, 0.32, 0.34, 0.32),
        ]
        + _arc_segments(0.28, 0.84, 0.10, 0.16, 95, 180, 10),
    )

    g["i"] = (
        0.18,
        [
            (0.09, 0.32, 0.09, 1.0),
            (0.09, 0.08, 0.09, 0.10),  # dot rendered as round-cap stroke
        ],
    )

    g["m"] = (
        0.82,
        [
            (0.08, 0.30, 0.08, 1.0),
            (0.41, 0.52, 0.41, 1.0),
            (0.74, 0.52, 0.74, 1.0),
        ]
        + _arc_segments(0.245, 0.52, 0.165, 0.22, 180, 360, 16)
        + _arc_segments(0.575, 0.52, 0.165, 0.22, 180, 360, 16),
    )

    g["z"] = (
        0.50,
        [
            (0.05, 0.32, 0.45, 0.32),
            (0.45, 0.32, 0.05, 1.0),
            (0.05, 1.0, 0.45, 1.0),
        ],
    )

    g["e"] = (
        0.54,
        [
            (0.05, 0.63, 0.49, 0.63),
        ]
        + _arc_segments(0.27, 0.65, 0.22, 0.35, 38, 360, 26),
    )

    g["r"] = (
        0.38,
        [
            (0.08, 0.30, 0.08, 1.0),
        ]
        + _arc_segments(0.24, 0.52, 0.16, 0.21, 180, 305, 14),
    )

    g["o"] = (
        0.56,
        _arc_segments(0.28, 0.65, 0.23, 0.35, 0, 360, 28),
    )

    g[" "] = (0.30, [])
    return g


GLYPHS = _build_banner_glyphs()


def _layout_text_segments(
    text: str,
    x0: float,
    y_top: float,
    cap_h: float,
    tracking: float = 0.11,
    x_stretch: float = 1.0,
) -> Tuple[float, List[Tuple[float, float, float, float]]]:
    """Convert text into positioned stroke segments and return total width."""
    segs: List[Tuple[float, float, float, float]] = []
    cursor = x0
    w_scale = cap_h * x_stretch
    for idx, ch in enumerate(text):
        adv, g_segs = GLYPHS[ch]
        for ax, ay, bx, by in g_segs:
            segs.append(
                (
                    cursor + ax * w_scale,
                    y_top + ay * cap_h,
                    cursor + bx * w_scale,
                    y_top + by * cap_h,
                )
            )
        cursor += adv * w_scale
        if idx < len(text) - 1 and ch != " " and text[idx + 1] != " ":
            cursor += tracking * w_scale
    return cursor - x0, segs


def render_wide_banner_png(width: int = 310, height: int = 150) -> bytes:
    """Render Wide310x150Logo.png with full unclipped 'PC Optimizer Pro' title."""
    radius = 20.0
    half_w = width * 0.5
    half_h = height * 0.5
    border_w = 1.5

    # Logo mark positioned cleanly on the left side
    mark_box = 90.0
    mark_ox = 12.0
    mark_oy = (height - mark_box) * 0.5
    bolt, (dot_cx, dot_cy), dot_r = _scale_mark(mark_ox, mark_oy, mark_box)

    # Full title 'PC Optimizer Pro' sized to fit comfortably inside right safe margin
    title = "PC Optimizer Pro"
    cap_h = 18.8
    x_stretch = 1.12
    tracking = 0.095
    text_x = 92.0
    # Vertically center cap-height + slight visual balance for descender 'p'
    text_y = (height - cap_h) * 0.5 - 1.0
    text_w, text_segs = _layout_text_segments(
        title, text_x, text_y, cap_h, tracking, x_stretch=x_stretch
    )
    stroke_r = 1.14  # Stroke thickness ~2.28px at 310x150

    # Assert mathematically that text never clips the right safe margin (>= 18px)
    right_margin = width - (text_x + text_w)
    if right_margin < 16.0:
        raise RuntimeError(
            f"Banner wordmark violates safe right margin: {right_margin:.1f}px"
        )

    # Group segments with tight bounding boxes for fast pure-Python rendering
    pad = stroke_r + 1.5
    text_min_x = text_x - pad
    text_max_x = text_x + text_w + pad
    text_min_y = text_y - pad
    text_max_y = text_y + cap_h * 1.32 + pad

    seg_boxes = [
        (
            ax,
            ay,
            bx,
            by,
            min(ax, bx) - pad,
            max(ax, bx) + pad,
            min(ay, by) - pad,
            max(ay, by) + pad,
        )
        for (ax, ay, bx, by) in text_segs
    ]

    bolt_min_x = min(p[0] for p in bolt) - 2.0
    bolt_max_x = max(p[0] for p in bolt) + 2.0
    bolt_min_y = min(p[1] for p in bolt) - 2.0
    bolt_max_y = max(p[1] for p in bolt) + 2.0

    buf = bytearray(width * height * 4)
    idx = 0
    for y in range(height):
        py = y + 0.5
        row_segs = (
            [sb for sb in seg_boxes if sb[6] <= py <= sb[7]]
            if text_min_y <= py <= text_max_y
            else []
        )
        in_bolt_y = bolt_min_y <= py <= bolt_max_y
        in_dot_y = (dot_cy - dot_r - 2.0) <= py <= (dot_cy + dot_r + 2.0)

        for x in range(width):
            px = x + 0.5
            rect_sdf = _sdf_rounded_rect(px, py, half_w, half_h, half_w, half_h, radius)
            bg_a = _coverage(rect_sdf, aa=0.75)
            if bg_a <= 0.0:
                idx += 4
                continue

            r, g, b, a = float(BG_RGB[0]), float(BG_RGB[1]), float(BG_RGB[2]), bg_a

            # Subtle inner border matching dark desktop surface polish
            rim_sdf = abs(rect_sdf + border_w * 0.5) - border_w * 0.5
            rim_a = _coverage(rim_sdf, aa=0.65) * 0.8 * bg_a
            if rim_a > 0.0:
                r, g, b, a = _blend_over(r, g, b, a, BORDER_RGB, rim_a)

            if in_bolt_y and bolt_min_x <= px <= bolt_max_x:
                bolt_a = _coverage(_sdf_polygon(px, py, bolt), aa=0.7) * bg_a
                if bolt_a > 0.0:
                    r, g, b, a = _blend_over(r, g, b, a, BOLT_RGB, bolt_a)

            if in_dot_y and (dot_cx - dot_r - 2.0) <= px <= (dot_cx + dot_r + 2.0):
                dot_a = _coverage(_sdf_circle(px, py, dot_cx, dot_cy, dot_r), aa=0.7) * bg_a
                if dot_a > 0.0:
                    r, g, b, a = _blend_over(r, g, b, a, DOT_RGB, dot_a)

            if row_segs and text_min_x <= px <= text_max_x:
                min_d = float("inf")
                for ax, ay, bx, by, x0, x1, _y0, _y1 in row_segs:
                    if x0 <= px <= x1:
                        d = _dist_segment(px, py, ax, ay, bx, by)
                        if d < min_d:
                            min_d = d
                if min_d < stroke_r + 1.0:
                    text_a = _coverage(min_d - stroke_r, aa=0.65) * bg_a
                    if text_a > 0.0:
                        r, g, b, a = _blend_over(r, g, b, a, TITLE_RGB, text_a)

            buf[idx] = int(round(max(0.0, min(255.0, r))))
            buf[idx + 1] = int(round(max(0.0, min(255.0, g))))
            buf[idx + 2] = int(round(max(0.0, min(255.0, b))))
            buf[idx + 3] = int(round(max(0.0, min(255.0, a * 255.0))))
            idx += 4

    return encode_png_rgba(width, height, bytes(buf))


def render_logo_svg() -> str:
    """Return crisp square vector SVG brand mark (512x512)."""
    bolt, (dot_cx, dot_cy), dot_r = _scale_mark(-10.24, -10.24, 532.48)
    pts = " ".join(f"{x:.2f},{y:.2f}" for x, y in bolt)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="PC Optimizer Pro logo">\n'
        f'  <rect x="0" y="0" width="512" height="512" rx="108" ry="108" fill="{BG_HEX}"/>\n'
        f'  <rect x="4" y="4" width="504" height="504" rx="104" ry="104" fill="none" stroke="{BORDER_HEX}" stroke-width="6"/>\n'
        f'  <polygon points="{pts}" fill="{BOLT_HEX}"/>\n'
        f'  <circle cx="{dot_cx:.2f}" cy="{dot_cy:.2f}" r="{dot_r:.2f}" fill="{DOT_HEX}"/>\n'
        "</svg>\n"
    )


def render_banner_svg() -> str:
    """Return crisp wide vector SVG banner (620x300) with zero clipping."""
    bolt, (dot_cx, dot_cy), dot_r = _scale_mark(24.0, 58.0, 184.0)
    pts = " ".join(f"{x:.2f},{y:.2f}" for x, y in bolt)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 620 300" width="620" height="300" role="img" aria-label="PC Optimizer Pro banner">\n'
        f'  <rect x="0" y="0" width="620" height="300" rx="40" ry="40" fill="{BG_HEX}"/>\n'
        f'  <rect x="2" y="2" width="616" height="296" rx="38" ry="38" fill="none" stroke="{BORDER_HEX}" stroke-width="3"/>\n'
        f'  <polygon points="{pts}" fill="{BOLT_HEX}"/>\n'
        f'  <circle cx="{dot_cx:.2f}" cy="{dot_cy:.2f}" r="{dot_r:.2f}" fill="{DOT_HEX}"/>\n'
        f'  <text x="196" y="164" fill="{TITLE_HEX}" '
        'font-family="Segoe UI, Inter, -apple-system, BlinkMacSystemFont, Roboto, Helvetica, Arial, sans-serif" '
        'font-size="46" font-weight="600" letter-spacing="-0.5" '
        'textLength="380" lengthAdjust="spacingAndGlyphs">PC Optimizer Pro</text>\n'
        "</svg>\n"
    )


def generate_assets(
    out_dir: Path,
    pc_icons_dir: Optional[Path] = None,
    android_res_dir: Optional[Path] = None,
) -> List[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []

    def save_bytes(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        written.append(path)

    def save_text(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append(path)

    # SVGs
    save_text(out_dir / "logo.svg", render_logo_svg())
    save_text(out_dir / "banner.svg", render_banner_svg())

    # Cache rendered square sizes so icon-256 / icon-128@2x / ICO reuse cleanly
    square_cache: dict[int, bytes] = {}

    def get_square(sz: int) -> bytes:
        if sz not in square_cache:
            square_cache[sz] = render_square_icon_png(sz)
        return square_cache[sz]

    square_targets = [
        ("icon-32.png", 32),
        ("icon-128.png", 128),
        ("icon-256.png", 256),
        ("icon-512.png", 512),
        ("icon-128@2x.png", 256),
        ("StoreLogo.png", 50),
        ("Square44x44Logo.png", 44),
        ("Square150x150Logo.png", 150),
    ]
    for filename, sz in square_targets:
        save_bytes(out_dir / filename, get_square(sz))

    # Wide banner PNG (unclipped 'PC Optimizer Pro')
    save_bytes(out_dir / "Wide310x150Logo.png", render_wide_banner_png(310, 150))

    # Multi-size PNG-in-ICO
    ico_entries = [(sz, get_square(sz)) for sz in ICO_SIZES]
    save_bytes(out_dir / "icon.ico", encode_ico_from_pngs(ico_entries))

    # Optional copy destinations (explicitly opted in via CLI flags)
    if pc_icons_dir is not None:
        pc_icons_dir.mkdir(parents=True, exist_ok=True)
        pc_files = [
            "icon-32.png",
            "icon-128.png",
            "icon-128@2x.png",
            "icon-256.png",
            "icon.ico",
            "StoreLogo.png",
            "Square44x44Logo.png",
            "Square150x150Logo.png",
            "Wide310x150Logo.png",
        ]
        for fname in pc_files:
            dest = pc_icons_dir / fname
            shutil.copy2(out_dir / fname, dest)
            written.append(dest)

    if android_res_dir is not None:
        for folder, sz in ANDROID_MIPMAPS:
            save_bytes(android_res_dir / folder / "ic_launcher.png", get_square(sz))
            save_bytes(
                android_res_dir / folder / "ic_launcher_round.png", get_square(sz)
            )

    return written


def parse_args(argv: Optional[Iterable[str]] = None) -> argparse.Namespace:
    default_out = Path(__file__).resolve().parent.parent / "assets" / "brand"
    parser = argparse.ArgumentParser(
        description="Generate PC Optimizer Pro / ApexOpt brand icons, ICO, and SVGs (stdlib only)."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=default_out,
        help="Primary output directory (default: assets/brand).",
    )
    parser.add_argument(
        "--pc-icons-dir",
        type=Path,
        default=None,
        help="Optional Tauri PC icons output directory.",
    )
    parser.add_argument(
        "--android-res-dir",
        type=Path,
        default=None,
        help="Optional Android res/ directory for mipmap launcher icons.",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Optional[Iterable[str]] = None) -> int:
    args = parse_args(argv)
    written = generate_assets(
        out_dir=args.out_dir,
        pc_icons_dir=args.pc_icons_dir,
        android_res_dir=args.android_res_dir,
    )
    print(f"Generated {len(written)} brand asset file(s):")
    for path in written:
        print(f"  {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

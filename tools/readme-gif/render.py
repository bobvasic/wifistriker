#!/usr/bin/env python3
"""Draws the README recording from the screens that screens.rs writes.

    render.py DIR OUT.gif [STILL.webp]
    render.py --text SCREEN.json...

Each screen in DIR is drawn as SVG inside a window frame, photographed by
headless Chrome at 1.5x and joined into a looping GIF with one shared
palette. STILL.webp, when named, is a frame of the capture radar: the
website's picture for visitors who prefer reduced motion. Set CHROME to use
another Chrome or Chromium binary. --text prints screens as plain text.
"""
import json
import os
import subprocess
import sys
from xml.sax.saxutils import escape

from PIL import Image

CW, CH, FS = 8.5, 18, 14  # cell width, cell height and font size, in CSS pixels
BG = (7, 17, 15)
SCALE = os.environ.get("SCALE", "1.5")
CHROME = os.environ.get("CHROME", "google-chrome")
BOX = set("─│╭╮╰╯├┤┬┴┼═║╔╗╚╝")
BLOCKS = "▁▂▃▄▅▆▇█"

# The loop: (screen, milliseconds shown). It opens on one turn of the
# discovery radar and follows the workflow to the capture radar and on.
SEQUENCE = (
    [(f"sweep-f{i:02}", 100) for i in range(48)]
    + [("discover", 2400), ("capture-ready", 1600)]
    + [(f"capture-f{i:02}", 100) for i in range(48)]
    + [("audit", 1500), ("audit-all", 2800), ("audit-running", 2600)]
    + [("report-secret", 3200), ("report", 2400)]
    + [("authorize", 2400), ("adapter", 2200)]
)
STILL = "capture-f20"


def col(c):
    return "#%02x%02x%02x" % tuple(c)


def box(ch, x, y, c):
    """A box-drawing glyph as a vector path, so that the lines join."""
    cx, cy, r, b, d, rr = x + CW / 2, y + CH / 2, x + CW, y + CH, 1.6, 4
    paths = {
        "─": f"M{x},{cy}H{r}", "│": f"M{cx},{y}V{b}",
        "╭": f"M{cx},{b}V{cy+rr}Q{cx},{cy} {cx+rr},{cy}H{r}",
        "╮": f"M{cx},{b}V{cy+rr}Q{cx},{cy} {cx-rr},{cy}H{x}",
        "╰": f"M{cx},{y}V{cy-rr}Q{cx},{cy} {cx+rr},{cy}H{r}",
        "╯": f"M{cx},{y}V{cy-rr}Q{cx},{cy} {cx-rr},{cy}H{x}",
        "├": f"M{cx},{y}V{b}M{cx},{cy}H{r}", "┤": f"M{cx},{y}V{b}M{cx},{cy}H{x}",
        "┬": f"M{x},{cy}H{r}M{cx},{cy}V{b}", "┴": f"M{x},{cy}H{r}M{cx},{cy}V{y}",
        "┼": f"M{x},{cy}H{r}M{cx},{y}V{b}",
        "═": f"M{x},{cy-d}H{r}M{x},{cy+d}H{r}", "║": f"M{cx-d},{y}V{b}M{cx+d},{y}V{b}",
        "╔": f"M{cx-d},{b}V{cy-d}H{r}M{cx+d},{b}V{cy+d}H{r}",
        "╗": f"M{cx+d},{b}V{cy-d}H{x}M{cx-d},{b}V{cy+d}H{x}",
        "╚": f"M{cx-d},{y}V{cy+d}H{r}M{cx+d},{y}V{cy-d}H{r}",
        "╝": f"M{cx+d},{y}V{cy+d}H{x}M{cx-d},{y}V{cy-d}H{x}",
    }
    return f'<path d="{paths[ch]}" stroke="{c}" stroke-width="1.15" fill="none"/>'


def load(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def render(directory, name, pad=36):
    """Draws one screen and returns the path of its PNG."""
    screen = load(os.path.join(directory, f"{name}.json"))
    w, h, cells = screen["w"], screen["h"], screen["cells"]
    TB, IN = 38, 14
    tw, th = w * CW, h * CH
    ww, wh = tw + 2 * IN, th + TB + 2 * IN
    W, H = ww + 2 * pad, wh + 2 * pad
    ox, oy = pad + IN, pad + TB + IN
    shadow = ' filter="url(#sh)"' if pad else ""
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
         f'''<defs>
<pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#1b2a26"/></pattern>
<linearGradient id="tb" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1a2b27"/><stop offset="1" stop-color="#13221f"/></linearGradient>
<filter id="sh" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="14" stdDeviation="16" flood-color="#000" flood-opacity=".55"/></filter>
<clipPath id="win"><rect x="{pad}" y="{pad}" width="{ww}" height="{wh}" rx="12"/></clipPath>
</defs>''']
    if pad:
        o.append(f'<rect width="{W}" height="{H}" fill="#0d1715"/><rect width="{W}" height="{H}" fill="url(#dots)"/>')
    o.append(f'<rect x="{pad}" y="{pad}" width="{ww}" height="{wh}" rx="12" fill="{col(BG)}"{shadow}/>')
    o.append(f'<g clip-path="url(#win)"><rect x="{pad}" y="{pad}" width="{ww}" height="{TB}" fill="url(#tb)"/>'
             f'<rect x="{pad}" y="{pad+TB-1}" width="{ww}" height="1" fill="#24493e" fill-opacity=".8"/></g>')
    for i, c in enumerate(("#dc263a", "#ffc96b", "#6cf5ba")):
        o.append(f'<circle cx="{pad+22+i*20}" cy="{pad+TB/2}" r="6" fill="{c}"/>')
    o.append(f'<text x="{pad+ww/2}" y="{pad+TB/2+4.5}" text-anchor="middle" font-family="DejaVu Sans Mono" font-size="12.5" fill="#9bbfb3">wifistriker</text>')
    o.append(f'<text x="{pad+ww-18}" y="{pad+TB/2+4.5}" text-anchor="end" font-family="DejaVu Sans Mono" font-size="11.5" fill="#5f8377">{w} × {h}</text>')
    o.append(f'<rect x="{pad+.5}" y="{pad+.5}" width="{ww-1}" height="{wh-1}" rx="11.5" fill="none" stroke="#2c4a41"/>')
    o.append(f'<g font-family="DejaVu Sans Mono" font-size="{FS}" text-anchor="middle">')
    for y in range(h):
        row = cells[y * w:(y + 1) * w]
        py = oy + y * CH
        x = 0
        while x < w:  # background runs
            bg = row[x]["bg"]
            x0 = x
            while x < w and row[x]["bg"] == bg:
                x += 1
            if bg and tuple(bg) != BG:
                o.append(f'<rect x="{ox+x0*CW}" y="{py}" width="{(x-x0)*CW}" height="{CH}" fill="{col(bg)}" shape-rendering="crispEdges"/>')
        runs = {}
        for x, c in enumerate(row):
            s = c["s"]
            fg = col(c["fg"] or (215, 238, 230))
            px = ox + x * CW
            if s == " ":
                continue
            if s in BOX:
                o.append(box(s, px, py, fg))
            elif 0x2800 < ord(s) <= 0x28ff:
                # Braille as dots: the font's own glyphs do not tile evenly.
                bits = ord(s) - 0x2800
                for bit, (bx, by) in zip((1, 2, 4, 64, 8, 16, 32, 128),
                                         [(0, 0), (0, 1), (0, 2), (0, 3), (1, 0), (1, 1), (1, 2), (1, 3)]):
                    if bits & bit:
                        o.append(f'<circle cx="{px + CW*(0.25+0.5*bx):.2f}" cy="{py + CH*(0.125+0.25*by):.2f}" r="1.25" fill="{fg}"/>')
            elif s in BLOCKS:
                # A run of one block glyph becomes one rectangle, without seams.
                n = 1
                while x + n < w and row[x + n]["s"] == s and row[x + n]["fg"] == c["fg"]:
                    row[x + n] = dict(row[x + n], s=" ")
                    n += 1
                bh = (BLOCKS.index(s) + 1) / 8 * CH
                o.append(f'<rect x="{px}" y="{py+CH-bh}" width="{n*CW}" height="{bh}" fill="{fg}" shape-rendering="crispEdges"/>')
            else:
                runs.setdefault((fg, c["b"]), []).append((px + CW / 2, s))
        for (fg, bold), items in runs.items():
            xs = " ".join(f"{p:.2f}" for p, _ in items)
            t = escape("".join(s for _, s in items))
            weight = ' font-weight="bold"' if bold else ""
            o.append(f'<text y="{py+13.6}" x="{xs}" fill="{fg}"{weight}>{t}</text>')
    o.append("</g></svg>")
    html = os.path.abspath(os.path.join(directory, f"{name}.html"))
    png = os.path.abspath(os.path.join(directory, f"{name}.png"))
    with open(html, "w", encoding="utf-8") as file:
        file.write('<!doctype html><meta charset="utf-8"><style>html,body{margin:0;background:transparent}svg{display:block}</style>' + "\n".join(o))
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=" + SCALE,
                    f"--window-size={int(W+.999)},{int(H+.999)}", f"--screenshot={png}", "file://" + html],
                   check=True, capture_output=True)
    return png


def main(args):
    if args[:1] == ["--text"]:
        for path in args[1:]:
            screen = load(path)
            w, h = screen["w"], screen["h"]
            print("=====", screen["name"], w, h)
            for y in range(h):
                print("".join(c["s"] for c in screen["cells"][y * w:(y + 1) * w]).rstrip())
        return
    if len(args) not in (2, 3):
        sys.exit(__doc__)
    directory, out = args[0], args[1]
    frames = [Image.open(render(directory, name)).convert("RGB") for name, _ in SEQUENCE]
    # One palette for every frame, taken from the long-held ones and a few of
    # the animation, so that colours do not shift from frame to frame. The
    # octree keeps the large flat panel colours, which MAXCOVERAGE dropped.
    keys = [f for f, (n, d) in zip(frames, SEQUENCE) if d > 500 or n.endswith(("0", "8"))]
    sheet = Image.new("RGB", (keys[0].width, keys[0].height * len(keys)))
    for i, k in enumerate(keys):
        sheet.paste(k, (0, i * k.height))
    pal = sheet.quantize(colors=255, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
    q = [f.quantize(palette=pal, dither=Image.Dither.NONE) for f in frames]
    q[0].save(out, save_all=True, append_images=q[1:], duration=[d for _, d in SEQUENCE],
              loop=0, optimize=False, disposal=1)
    print(out, frames[0].size, len(q), "frames", os.path.getsize(out) // 1024, "KiB")
    if len(args) == 3:
        still = frames[[name for name, _ in SEQUENCE].index(STILL)]
        still.save(args[2], "WEBP", lossless=True, method=6)
        print(args[2], os.path.getsize(args[2]) // 1024, "KiB")


if __name__ == "__main__":
    main(sys.argv[1:])

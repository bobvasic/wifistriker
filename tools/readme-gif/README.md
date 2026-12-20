# README recording

`assets/wifistriker-tui.gif`, the walkthrough at the top of the README, is
drawn by WiFiStriker's own interface code. `screens.rs` stages each screen
with demonstration data, draws it at 120 × 47 with Ratatui's test backend and
writes every cell to JSON. `render.py` draws the cells as SVG, photographs
them with headless Chrome and joins the pictures into a GIF.

It needs Google Chrome (or Chromium, named in `CHROME`), Python 3 with
Pillow, and the DejaVu Sans Mono font. From the repository root:

```sh
cargo test readme_screens -- --ignored
python3 tools/readme-gif/render.py target/readme-gif assets/wifistriker-tui.gif \
  target/readme-gif/wifistriker-tui.webp
```

The screens and their JSON go to `target/readme-gif` (or `README_GIF_DIR`).
The WebP is a still of the capture radar.

- **Data:** keep it fictional: lab network names, locally administered `02:`
  MAC addresses, a made-up passphrase.
- **Order and timing:** `SEQUENCE` in `render.py`. The loop opens on one turn
  of the discovery radar, which leads to the capture radar, and a new feature
  belongs in it, shown in use.
- **Checking wording:** `python3 tools/readme-gif/render.py --text
  target/readme-gif/audit.json` prints a screen as text.
- **Runs differ only at the radars:** the beam follows real elapsed time, so a
  few milliseconds of drawing time turn it by under a degree from one run to
  the next. Every other screen comes out identical.
- **Website:** wifistriker.com shows a copy of the GIF, with the WebP as the
  still for visitors who prefer reduced motion. Copy both to its `public/`
  folder when they change.

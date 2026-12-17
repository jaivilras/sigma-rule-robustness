"""Record the README demo from a real run.

Runs the listed `sigrob` commands, captures what they print and renders it as
an animated GIF plus a plain-text transcript. Nothing is typed by hand: the
frames are the commands' actual output.

    python scripts/record_demo.py            (Windows, after `sigrob fetch`)
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
RULE_ID = "7dbbcac2-57a0-45ac-b306-ff30a8bd2981"
COMMANDS = [
    ["sigrob", "fetch"],
    [
        "sigrob",
        "variants",
        "tool.exe export /format:csv C:\\Temp\\out.csv",
        "--image",
        "C:\\Tools\\tool.exe",
        "--live",
    ],
    ["sigrob", "evaluate", "--verify", "live", "--out", "out", "--expect", "results"],
    ["sigrob", "report", "--rule", RULE_ID],
]
COLS, ROWS = 122, 36
BACKGROUND, TEXT, PROMPT = (13, 17, 23), (201, 209, 217), (126, 231, 135)
FONT_CANDIDATES = [
    "C:/Windows/Fonts/consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]


def shown(command: list[str]) -> str:
    return " ".join(f'"{part}"' if " " in part else part for part in command)


def run(command: list[str]) -> list[str]:
    module = [sys.executable, "-m", "sigma_robustness.cli", *command[1:]]
    proc = subprocess.run(module, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        raise SystemExit(f"{shown(command)} failed:\n{proc.stderr}")
    lines: list[str] = []
    for line in proc.stdout.rstrip("\n").split("\n"):
        lines.extend(textwrap.wrap(line, COLS, subsequent_indent="  ") or [""])
    return lines


def load_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for candidate in FONT_CANDIDATES:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gif", default=str(ROOT / "docs" / "demo.gif"))
    parser.add_argument("--transcript", default=str(ROOT / "docs" / "demo-transcript.txt"))
    args = parser.parse_args()

    font = load_font(15)
    left, top, right, bottom = font.getbbox("M")
    char_w, line_h = right - left, int((bottom - top) * 1.7)
    size = (COLS * char_w + 24, ROWS * line_h + 24)

    screen: list[tuple[str, bool]] = []
    frames: list[Image.Image] = []
    durations: list[int] = []
    transcript: list[str] = []

    def snapshot(duration: int) -> None:
        image = Image.new("RGB", size, BACKGROUND)
        draw = ImageDraw.Draw(image)
        for row, (text, is_prompt) in enumerate(screen[-ROWS:]):
            draw.text((12, 12 + row * line_h), text, font=font, fill=PROMPT if is_prompt else TEXT)
        frames.append(image)
        durations.append(duration)

    for command in COMMANDS:
        prompt = "$ " + shown(command)
        screen.append((prompt, True))
        transcript.append(prompt)
        snapshot(1200)
        output = run(command)
        transcript.extend([*output, ""])
        for start in range(0, len(output), 4):
            screen.extend((line, False) for line in output[start : start + 4])
            snapshot(260)
        screen.append(("", False))
        durations[-1] = 4500

    frames[0].save(
        args.gif,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    Path(args.transcript).write_text("\n".join(transcript).rstrip() + "\n", encoding="utf-8")
    print(f"{len(frames)} frames written")


if __name__ == "__main__":
    main()

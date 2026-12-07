#!/usr/bin/env python3
"""Generate the exact-scale printable Sibyl paper wheel.

The wheel performs C = (P + K) mod 26, where A=0 and Z=25.
It is a physical lookup aid only; it does not generate or distribute keys.

The PDFs carry the borrowed-phone address and the paper rules, so the address
is a required argument:

    python3 scripts/generate_paper_cipher_wheel.py --helper-url https://sibyl-helper.vercel.app

Output is byte-identical for the same inputs and the reportlab version pinned
in scripts/requirements-printouts.txt. CI rebuilds the PDFs and fails if they
differ from the committed ones.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from urllib.parse import urlsplit

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, LETTER, landscape
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfgen.canvas import Canvas


MM = 72.0 / 25.4
INK = colors.HexColor("#111111")
MID = colors.HexColor("#666666")
LIGHT = colors.HexColor("#D8D8D8")
PALE = colors.HexColor("#F3F3F3")
ACCENT = colors.HexColor("#1769AA")
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
ROOT = Path(__file__).resolve().parents[1]
RULES_PATH = ROOT / "apps" / "helper-web" / "src" / "paper-rules.json"
DEFAULT_OUT_DIR = ROOT / "apps" / "helper-web" / "public" / "printouts"


def helper_host(url: str) -> str:
    """The address people type: the host only, since browsers add https."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise SystemExit(f"--helper-url must be a plain https origin, got {url!r}")
    return parts.hostname


def load_rules(host: str) -> list[str]:
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8"))["rules"]
    return [rule.replace("{address}", host) for rule in rules]


def assert_fits(text: str, font: str, size: float, max_width: float) -> None:
    width = stringWidth(text, font, size)
    if width > max_width:
        raise SystemExit(f"Text does not fit ({width:.0f} > {max_width:.0f} pt): {text!r}")


def mm(value: float) -> float:
    return value * MM


def centered_text(
    canvas: Canvas,
    text: str,
    x: float,
    y: float,
    font: str = "Helvetica",
    size: float = 10,
    color=INK,
) -> None:
    canvas.setFillColor(color)
    canvas.setFont(font, size)
    canvas.drawCentredString(x, y, text)


def draw_cut_circle(canvas: Canvas, cx: float, cy: float, radius: float) -> None:
    canvas.saveState()
    canvas.setStrokeColor(INK)
    canvas.setLineWidth(0.8)
    canvas.setDash(5, 3)
    canvas.circle(cx, cy, radius, stroke=1, fill=0)
    canvas.restoreState()


def draw_hole(canvas: Canvas, cx: float, cy: float) -> None:
    canvas.saveState()
    canvas.setStrokeColor(INK)
    canvas.setLineWidth(0.7)
    canvas.circle(cx, cy, mm(1.5), stroke=1, fill=0)
    canvas.line(cx - mm(3), cy, cx + mm(3), cy)
    canvas.line(cx, cy - mm(3), cx, cy + mm(3))
    centered_text(canvas, "PUNCH", cx, cy - mm(7), "Helvetica-Bold", 5.5, MID)
    canvas.restoreState()


def polar(cx: float, cy: float, radius: float, index: int) -> tuple[float, float]:
    angle = math.radians(90 - index * (360.0 / 26.0))
    return cx + radius * math.cos(angle), cy + radius * math.sin(angle)


def draw_base(canvas: Canvas, cx: float, cy: float) -> None:
    outer = mm(72)
    draw_cut_circle(canvas, cx, cy, outer)

    canvas.saveState()
    canvas.setStrokeColor(LIGHT)
    canvas.setLineWidth(0.45)
    for i in range(26):
        angle = math.radians(90 - i * (360.0 / 26.0))
        x1 = cx + mm(50.5) * math.cos(angle)
        y1 = cy + mm(50.5) * math.sin(angle)
        x2 = cx + mm(71) * math.cos(angle)
        y2 = cy + mm(71) * math.sin(angle)
        canvas.line(x1, y1, x2, y2)
    canvas.restoreState()

    for i, letter in enumerate(ALPHABET):
        nx, ny = polar(cx, cy, mm(67), i)
        lx, ly = polar(cx, cy, mm(57.5), i)
        centered_text(canvas, f"{i:02d}", nx, ny - 2.2, "Helvetica", 6.7, MID)
        centered_text(canvas, letter, lx, ly - 4.0, "Helvetica-Bold", 12.5, INK)

    centered_text(canvas, "KEY NUMBER", cx, cy + mm(35), "Helvetica-Bold", 8, MID)
    centered_text(canvas, "OUTER LETTER = ENCODED", cx, cy + mm(28), "Helvetica-Bold", 8.5, INK)
    centered_text(canvas, "BASE", cx, cy - mm(28), "Helvetica-Bold", 8, MID)
    draw_hole(canvas, cx, cy)


def draw_rotor(canvas: Canvas, cx: float, cy: float, host: str) -> None:
    radius = mm(49)
    canvas.saveState()
    canvas.setFillColor(colors.white)
    canvas.circle(cx, cy, radius, stroke=0, fill=1)
    canvas.restoreState()
    draw_cut_circle(canvas, cx, cy, radius)

    canvas.saveState()
    canvas.setStrokeColor(LIGHT)
    canvas.setLineWidth(0.4)
    for i in range(26):
        angle = math.radians(90 - i * (360.0 / 26.0))
        x1 = cx + mm(32) * math.cos(angle)
        y1 = cy + mm(32) * math.sin(angle)
        x2 = cx + mm(48) * math.cos(angle)
        y2 = cy + mm(48) * math.sin(angle)
        canvas.line(x1, y1, x2, y2)
    canvas.restoreState()

    # The KEY arrow is printed on the moving dial and points outward.
    canvas.saveState()
    canvas.setFillColor(ACCENT)
    canvas.setStrokeColor(ACCENT)
    pointer = canvas.beginPath()
    pointer.moveTo(cx, cy + mm(48))
    pointer.lineTo(cx - mm(6), cy + mm(36))
    pointer.lineTo(cx + mm(6), cy + mm(36))
    pointer.close()
    canvas.drawPath(pointer, stroke=1, fill=1)
    centered_text(canvas, "KEY", cx, cy + mm(38.5), "Helvetica-Bold", 5.7, colors.white)
    canvas.restoreState()

    for i, letter in enumerate(ALPHABET):
        letter_radius = mm(31) if letter == "A" else mm(41)
        lx, ly = polar(cx, cy, letter_radius, i)
        centered_text(canvas, letter, lx, ly - 4.2, "Helvetica-Bold", 12.5, INK)

    centered_text(canvas, "INNER LETTER = REAL MESSAGE", cx, cy + mm(18), "Helvetica-Bold", 7.5, INK)
    centered_text(canvas, "TURN THE BLUE KEY ARROW", cx, cy + mm(11), "Helvetica-Bold", 7.2, MID)
    centered_text(canvas, "TO THE NEXT STAMP NUMBER", cx, cy + mm(5), "Helvetica-Bold", 7.2, MID)
    # The one address borrowed phones may open, on the part people keep.
    # Below the center the free disc is about 31 mm across at this height.
    assert_fits(host, "Helvetica-Bold", 7.6, mm(40))
    centered_text(canvas, "BORROWED PHONES OPEN ONLY", cx, cy - mm(14), "Helvetica-Bold", 5.8, MID)
    centered_text(canvas, host, cx, cy - mm(20), "Helvetica-Bold", 7.6, ACCENT)
    draw_hole(canvas, cx, cy)


def draw_scale(canvas: Canvas, x: float, y: float) -> None:
    length = mm(100)
    canvas.saveState()
    canvas.setStrokeColor(INK)
    canvas.setLineWidth(1)
    canvas.line(x, y, x + length, y)
    canvas.line(x, y - mm(2), x, y + mm(2))
    canvas.line(x + length, y - mm(2), x + length, y + mm(2))
    centered_text(canvas, "This line must measure exactly 100 mm", x + length / 2, y + mm(3), "Helvetica", 7.5)
    canvas.restoreState()


def draw_page_one(canvas: Canvas, page_size: tuple[float, float], host: str) -> None:
    width, height = landscape(page_size)
    canvas.setPageSize((width, height))

    centered_text(canvas, "SIBYL PAPER WHEEL", width / 2, height - mm(12), "Helvetica-Bold", 15)
    centered_text(
        canvas,
        "Print at 100% / Actual Size. Do not use Fit to Page.",
        width / 2,
        height - mm(20),
        "Helvetica-Bold",
        9,
    )

    base_cx = mm(78)
    rotor_cx = width - mm(58)
    cy = height / 2 - mm(2)
    draw_base(canvas, base_cx, cy)
    draw_rotor(canvas, rotor_cx, cy, host)

    canvas.setStrokeColor(INK)
    canvas.setLineWidth(0.6)
    canvas.line(mm(155), mm(17), mm(155), height - mm(28))

    centered_text(canvas, "ASSEMBLY", rotor_cx, height - mm(35), "Helvetica-Bold", 9)
    steps = [
        "1. Cut out both dashed circles.",
        "2. Stack them with the center marks matched.",
        "3. Join the centers with a brass paper fastener.",
    ]
    canvas.setFillColor(INK)
    canvas.setFont("Helvetica", 7.8)
    y = height - mm(42)
    for step in steps:
        canvas.drawCentredString(rotor_cx, y, step)
        y -= mm(6)

    draw_scale(canvas, width - mm(118), mm(11))
    canvas.showPage()


def wrap_to_width(text: str, font: str, size: float, max_width: float) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = word if not current else f"{current} {word}"
        if stringWidth(candidate, font, size) <= max_width:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


INSTRUCTION_LINE_GAP = mm(5.3)


def draw_instruction_box(
    canvas: Canvas,
    x: float,
    y: float,
    width: float,
    height: float,
    title: str,
    lines: list[str],
) -> None:
    for line in lines:
        assert_fits(line, "Helvetica", 8.2, width - mm(8))
    if mm(17) + (len(lines) - 1) * INSTRUCTION_LINE_GAP > height - mm(3):
        raise SystemExit(f"Too many lines for the box {title!r}")
    canvas.saveState()
    canvas.setStrokeColor(INK)
    canvas.setLineWidth(0.7)
    canvas.roundRect(x, y, width, height, mm(2), stroke=1, fill=0)
    canvas.setFillColor(PALE)
    canvas.roundRect(x, y + height - mm(11), width, mm(11), mm(2), stroke=0, fill=1)
    canvas.setFillColor(INK)
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(x + mm(4), y + height - mm(7.3), title)
    canvas.setFont("Helvetica", 8.2)
    ty = y + height - mm(17)
    for line in lines:
        canvas.drawString(x + mm(4), ty, line)
        ty -= INSTRUCTION_LINE_GAP
    canvas.restoreState()


def draw_stamp_strip(
    canvas: Canvas,
    x: float,
    y: float,
    width: float,
    label: str,
    values: list[str] | None = None,
    label_width: float = mm(22),
) -> None:
    cell_width = (width - label_width) / 26
    cell_height = mm(10)
    canvas.saveState()
    canvas.setStrokeColor(INK)
    canvas.setLineWidth(0.45)
    canvas.rect(x, y, label_width, cell_height, stroke=1, fill=0)
    if label:
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica-Bold", 7)
        canvas.drawCentredString(x + label_width / 2, y + mm(3.5), label)
    else:
        # A blank line: the person writes the stamp name and part number.
        canvas.setFillColor(MID)
        canvas.setFont("Helvetica", 4.8)
        canvas.drawString(x + mm(1.5), y + mm(7.2), "STAMP AND #")
        canvas.drawString(x + label_width - mm(21), y + mm(7.2), "PART")
        canvas.drawRightString(x + label_width - mm(1.5), y + mm(7.2), "SEND/READ")
    for i in range(26):
        cell_x = x + label_width + i * cell_width
        canvas.rect(cell_x, y, cell_width, cell_height, stroke=1, fill=0)
        canvas.setFont("Helvetica", 4.8)
        canvas.setFillColor(MID)
        canvas.drawCentredString(cell_x + cell_width / 2, y + mm(7.2), str(i + 1))
        if values and i < len(values) and values[i]:
            canvas.setFont("Helvetica-Bold", 7.1)
            canvas.setFillColor(INK)
            canvas.drawCentredString(cell_x + cell_width / 2, y + mm(2.3), values[i])
    canvas.restoreState()


def draw_page_two(canvas: Canvas, page_size: tuple[float, float]) -> None:
    width, height = landscape(page_size)
    canvas.setPageSize((width, height))
    margin = mm(12)
    usable = width - 2 * margin

    centered_text(canvas, "USE THE WHEEL", width / 2, height - mm(13), "Helvetica-Bold", 15)
    centered_text(
        canvas,
        "The real message stays on paper. Only encoded letters go into a phone.",
        width / 2,
        height - mm(21),
        "Helvetica",
        9,
    )

    box_gap = mm(6)
    box_width = (usable - box_gap) / 2
    box_height = mm(47) + INSTRUCTION_LINE_GAP
    top_y = height - mm(27) - box_height
    draw_instruction_box(
        canvas,
        margin,
        top_y,
        box_width,
        box_height,
        "SEND: real message to encoded letters",
        [
            "1. Pick a stamp whose parts all say Send. Write the message, at most 24 letters, then XX.",
            "2. Turn the blue KEY arrow to the first number of Part 1.",
            "3. Find the letter on the INNER wheel. Write the OUTER letter below it.",
            "4. Do the next letter with the next number, to the end.",
            "5. Encode that result again with Part 2, and with every other part.",
            "6. Type only the last row of letters into your main phone.",
        ],
    )
    draw_instruction_box(
        canvas,
        margin + box_width + box_gap,
        top_y,
        box_width,
        box_height,
        "READ: encoded letters to real message",
        [
            "1. Copy the letters from your main phone onto paper.",
            "2. Put your main phone out of sight before you decode.",
            "3. Turn the blue KEY arrow to the first number of Part 1.",
            "4. Find the letter on the OUTER ring. Write the INNER letter below it.",
            "5. Do every letter, then decode that result with every other part.",
            "6. The message ends at XX. Any letters after it are filler.",
        ],
    )

    test_y = top_y - mm(25)
    canvas.setFillColor(INK)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(margin, test_y + mm(13), "TRY IT: HI must become KJ")
    sample = ["03", "01", "20", "04", "17"] + [""] * 21
    draw_stamp_strip(canvas, margin, test_y, usable, "TEST", sample)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(margin, test_y - mm(4), "First try: real H I      key 03 01      encoded K J")
    canvas.drawString(margin, test_y - mm(9), "Longer check: real H E L L O      key 03 01 20 04 17      encoded K F F P F")

    strips_top = test_y - mm(30)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(
        margin,
        strips_top + mm(13),
        "COPY EACH LINE HERE. First write its heading, like STAMP K7M2QX #1 \u00b7 Part 1 \u00b7 Send. Numbers run from 00 to 25.",
    )
    for row in range(5):
        draw_stamp_strip(canvas, margin, strips_top - row * mm(13), usable, "", label_width=mm(50))

    canvas.setFillColor(INK)
    canvas.setFont("Helvetica", 7.4)
    footer = [
        "The math: encode = (letter + number) mod 26, decode = (letter - number) mod 26, with A = 00 and Z = 25.",
        "The wheel only does the letter math. The numbers come from your borrowed phones. Read the rules on page 3 first.",
    ]
    for i, line in enumerate(footer):
        assert_fits(line, "Helvetica", 7.4, usable)
        canvas.drawString(margin, mm(16) - i * mm(4.3), line)

    canvas.showPage()


def draw_page_three(canvas: Canvas, page_size: tuple[float, float], host: str, rules: list[str]) -> None:
    width, height = landscape(page_size)
    canvas.setPageSize((width, height))
    margin = mm(16)
    usable = width - 2 * margin

    centered_text(canvas, "THE RULES", width / 2, height - mm(13), "Helvetica-Bold", 15)
    centered_text(
        canvas,
        "Both people follow every rule, every time. Keep this page with your wheel.",
        width / 2,
        height - mm(21),
        "Helvetica",
        9,
    )

    box_width = mm(190)
    box_height = mm(30)
    box_x = (width - box_width) / 2
    box_y = height - mm(29) - box_height
    assert_fits(host, "Helvetica-Bold", 24, box_width - mm(10))
    canvas.saveState()
    canvas.setStrokeColor(ACCENT)
    canvas.setLineWidth(1.2)
    canvas.roundRect(box_x, box_y, box_width, box_height, mm(3), stroke=1, fill=0)
    canvas.restoreState()
    centered_text(
        canvas,
        "ON EVERY BORROWED PHONE, TYPE THIS ADDRESS YOURSELF",
        width / 2,
        box_y + box_height - mm(7),
        "Helvetica-Bold",
        8,
        MID,
    )
    centered_text(canvas, host, width / 2, box_y + mm(10.5), "Helvetica-Bold", 24, ACCENT)
    centered_text(
        canvas,
        "Never get there from a link, a message, or a QR code.",
        width / 2,
        box_y + mm(4),
        "Helvetica",
        8,
    )

    number_width = mm(9)
    text_width = usable - number_width
    y = box_y - mm(13)
    for index, rule in enumerate(rules, start=1):
        lines = wrap_to_width(rule, "Helvetica", 12, text_width)
        canvas.setFillColor(ACCENT)
        canvas.setFont("Helvetica-Bold", 13)
        canvas.drawString(margin, y, str(index))
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica", 12)
        for line in lines:
            canvas.drawString(margin + number_width, y, line)
            y -= mm(6.2)
        y -= mm(4.4)
    if y < mm(20):
        raise SystemExit("The rules do not fit on page 3")

    centered_text(
        canvas,
        "Sibyl is an experimental prototype. It has not been independently security-audited.",
        width / 2,
        mm(12),
        "Helvetica",
        7.5,
        MID,
    )
    canvas.showPage()


def build_pdf(output_path: Path, page_size: tuple[float, float], host: str, rules: list[str]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    # invariant=1 fixes the dates and document id. No compression, so the
    # bytes do not depend on the machine's zlib build, and the printed
    # address can be found in the file with grep.
    canvas = Canvas(str(output_path), pagesize=landscape(page_size), pageCompression=0, invariant=1)
    canvas.setTitle("Sibyl paper wheel")
    canvas.setAuthor("Sibyl")
    canvas.setSubject(f"Borrowed phones open only {host}")
    draw_page_one(canvas, page_size, host)
    draw_page_two(canvas, page_size)
    draw_page_three(canvas, page_size, host, rules)
    canvas.save()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--helper-url",
        required=True,
        help="The borrowed-phone page, for example https://sibyl-helper.vercel.app",
    )
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    host = helper_host(args.helper_url)
    rules = load_rules(host)
    for name, size in (("paper-cipher-wheel-us-letter.pdf", LETTER), ("paper-cipher-wheel-a4.pdf", A4)):
        output = args.out_dir / name
        build_pdf(output, size, host, rules)
        print(output)


if __name__ == "__main__":
    main()

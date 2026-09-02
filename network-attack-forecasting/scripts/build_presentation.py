from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "submission" / "AEGIS-Technical-Presentation.pptx"
NAVY = RGBColor(7, 17, 23)
PANEL = RGBColor(14, 31, 39)
CYAN = RGBColor(54, 224, 208)
AMBER = RGBColor(244, 184, 96)
WHITE = RGBColor(235, 244, 246)
MUTED = RGBColor(150, 172, 181)
RED = RGBColor(246, 112, 112)


def main() -> None:
    deck = Presentation()
    deck.slide_width = Inches(13.333)
    deck.slide_height = Inches(7.5)
    _title_slide(deck)
    _architecture_slide(deck)
    _model_slide(deck)
    _results_slide(deck)
    _demo_slide(deck)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    deck.save(OUTPUT)
    print(f"wrote {len(deck.slides)} slides to {OUTPUT}")


def _base(deck: Presentation, number: int, section: str):
    slide = deck.slides.add_slide(deck.slide_layouts[6])
    background = slide.background.fill
    background.solid()
    background.fore_color.rgb = NAVY
    _text(slide, 0.55, 0.25, 9.5, 0.3, section.upper(), 10, CYAN, bold=True)
    _text(slide, 12.2, 0.25, 0.5, 0.3, f"0{number}", 10, MUTED, align=PP_ALIGN.RIGHT)
    _line(slide, 0.55, 0.65, 12.2, CYAN)
    return slide


def _title_slide(deck: Presentation) -> None:
    slide = _base(deck, 1, "SIH26153 · NTRO")
    _text(slide, 0.75, 1.2, 8.8, 1.2, "AEGIS", 46, WHITE, bold=True)
    _text(slide, 0.78, 2.25, 10.8, 0.85, "Forecast attacks before the kill chain completes", 27, CYAN, bold=True)
    _text(slide, 0.78, 3.3, 10.7, 0.75,
          "A probabilistic world model of network-state transitions — not another static intrusion classifier.",
          19, WHITE)
    _pill(slide, 0.78, 4.45, 2.2, "PCAP + FLOW")
    _pill(slide, 3.15, 4.45, 2.2, "K-STEP ROLLOUT")
    _pill(slide, 5.52, 4.45, 2.4, "INTERPRETABLE")
    _pill(slide, 8.09, 4.45, 2.2, "FULLY OFFLINE")
    _text(slide, 0.78, 6.55, 8.2, 0.35, "[TEAM NAME]  ·  [INSTITUTE]  ·  Smart India Hackathon 2026", 13, MUTED)
    _text(slide, 10.0, 6.48, 2.55, 0.45, "Open source\nNo cloud dependency", 12, AMBER, bold=True, align=PP_ALIGN.RIGHT)


def _architecture_slide(deck: Presentation) -> None:
    slide = _base(deck, 2, "End-to-end architecture")
    _heading(slide, "One canonical timeline from raw traffic to analyst action")
    labels = [
        ("PCAP / PCAPNG", "streaming IPv4/IPv6"),
        ("27-D STATE", "fixed UTC windows"),
        ("WORLD MODEL", "P(Sₜ₊₁ | Sₜ)"),
        ("K-STEP ENGINE", "risk · stage · σ"),
        ("DEFENDER", "drivers · flagged flows"),
    ]
    for index, (title, detail) in enumerate(labels):
        x = 0.55 + index * 2.55
        _panel(slide, x, 2.1, 2.05, 1.45)
        _text(slide, x + 0.16, 2.35, 1.73, 0.35, title, 14, CYAN, bold=True, align=PP_ALIGN.CENTER)
        _text(slide, x + 0.16, 2.85, 1.73, 0.4, detail, 11, WHITE, align=PP_ALIGN.CENTER)
        if index < len(labels) - 1:
            _text(slide, x + 2.1, 2.6, 0.4, 0.4, "→", 23, AMBER, bold=True, align=PP_ALIGN.CENTER)
    _panel(slide, 0.75, 4.35, 11.8, 1.45)
    _text(slide, 1.0, 4.62, 3.4, 0.3, "FLOW LEVEL", 12, AMBER, bold=True)
    _text(slide, 1.0, 5.02, 4.6, 0.55, "IPs · ports · 6 TCP flags · protocol · bytes · packets · duration · IAT", 13, WHITE)
    _text(slide, 6.0, 4.62, 3.4, 0.3, "PACKET LEVEL", 12, AMBER, bold=True)
    _text(slide, 6.0, 5.02, 5.8, 0.55, "TTL variance · TCP window · fragments · payload distribution · scan sequence · retransmits", 13, WHITE)
    _text(slide, 0.8, 6.3, 11.8, 0.4, "Safety controls: bounded streaming · strict timestamps · schema/version checks · SHA-256 artifacts", 12, MUTED, align=PP_ALIGN.CENTER)


def _model_slide(deck: Presentation) -> None:
    slide = _base(deck, 3, "Learned world model")
    _heading(slide, "Probabilistic autoregressive LSTM learns transition dynamics")
    _panel(slide, 0.7, 1.65, 4.0, 4.85)
    _text(slide, 1.0, 1.95, 3.4, 0.35, "TRAINING CONTRACT", 13, CYAN, bold=True)
    bullets = [
        "12 observed states → 5 future states",
        "Gaussian state NLL (mean + variance)",
        "Joint risk + six-way stage heads",
        "Chronological train / val / test",
        "Train-only scaling + early stopping",
        "Held-out temperature + threshold",
    ]
    _bullets(slide, 1.0, 2.5, 3.35, 3.4, bullets)
    _panel(slide, 5.0, 1.65, 3.45, 4.85)
    _text(slide, 5.28, 1.95, 2.9, 0.35, "FOR EACH FUTURE STEP", 13, CYAN, bold=True)
    for index, (value, label) in enumerate([
        ("μ, σ", "future network state"),
        ("P", "infiltration probability"),
        ("MITRE", "predicted attack stage"),
        ("∂risk", "signed feature attribution"),
    ]):
        y = 2.5 + index * 0.9
        _text(slide, 5.3, y, 0.85, 0.4, value, 18, AMBER, bold=True)
        _text(slide, 6.15, y + 0.03, 1.9, 0.35, label, 12, WHITE)
    _panel(slide, 8.75, 1.65, 3.85, 4.85)
    _text(slide, 9.03, 1.95, 3.3, 0.35, "EXPLAINABLE BY DESIGN", 13, CYAN, bold=True)
    _text(slide, 9.03, 2.55, 3.2, 1.15, "Gradient × input ranks the traffic features that push each horizon's risk up or down.", 15, WHITE)
    _text(slide, 9.03, 4.0, 3.2, 1.35, "Those state drivers are traced back to concrete recent flows: endpoint, port, protocol, score and reason.", 15, WHITE)
    _text(slide, 9.03, 5.75, 3.15, 0.35, "Analyst support — never auto-blocking", 11, AMBER, bold=True)


def _results_slide(deck: Presentation) -> None:
    slide = _base(deck, 4, "Real-data evidence")
    _heading(slide, "Chronological CIC-IDS2018 candidate beats logistic F1")
    horizons = ["+1", "+2", "+3", "+4", "+5"]
    world = [0.750, 0.750, 0.697, 0.657, 0.597]
    baseline = [0.250, 0.300, 0.308, 0.359, 0.308]
    chart_x, chart_y, chart_w, chart_h = 0.8, 2.0, 7.2, 3.8
    _panel(slide, chart_x, chart_y, chart_w, chart_h)
    for index, label in enumerate(horizons):
        x = chart_x + 0.55 + index * 1.28
        _bar(slide, x, chart_y + 3.25, 0.34, world[index], CYAN)
        _bar(slide, x + 0.39, chart_y + 3.25, 0.34, baseline[index], MUTED)
        _text(slide, x - 0.02, chart_y + 3.42, 0.82, 0.25, label, 10, WHITE, align=PP_ALIGN.CENTER)
    _text(slide, 1.25, 2.25, 2.2, 0.3, "■ World model", 11, CYAN)
    _text(slide, 3.25, 2.25, 2.2, 0.3, "■ Logistic", 11, MUTED)
    _text(slide, 1.05, 5.9, 6.8, 0.3, "F1 by forecast horizon · validation-selected operational thresholds", 10, MUTED, align=PP_ALIGN.CENTER)
    _panel(slide, 8.3, 2.0, 4.25, 3.8)
    _metric(slide, 8.65, 2.35, "0.750", "one-step F1", CYAN)
    _metric(slide, 10.55, 2.35, "0.050", "false-positive rate", AMBER)
    _metric(slide, 8.65, 3.75, "0.706", "recall", WHITE)
    _metric(slide, 10.55, 3.75, "0.475", "normalized state MAE", WHITE)
    _text(slide, 8.65, 5.18, 3.55, 0.38, "720 real one-minute windows · 155 attack windows", 10, MUTED, align=PP_ALIGN.CENTER)
    _text(slide, 0.9, 6.35, 11.6, 0.55, "HONEST LIMIT: one infiltration day, coarse single-stage mapping, flow CSV omits several packet fields. Cross-dataset + raw-PCAP validation is the release gate.", 11, RED, bold=True, align=PP_ALIGN.CENTER)


def _demo_slide(deck: Presentation) -> None:
    slide = _base(deck, 5, "Offline demo and path to deployment")
    _heading(slide, "From local traffic file to proactive analyst decision")
    steps = [
        ("01", "UPLOAD", "PCAP · PCAPNG · CSV"),
        ("02", "FORECAST", "risk timeline + stages"),
        ("03", "EXPLAIN", "drivers + flagged flows"),
        ("04", "COMPARE", "K-step vs logistic"),
    ]
    for index, (number, title, detail) in enumerate(steps):
        x = 0.7 + index * 3.08
        _panel(slide, x, 1.75, 2.65, 1.55)
        _text(slide, x + 0.2, 2.0, 0.45, 0.4, number, 16, AMBER, bold=True)
        _text(slide, x + 0.72, 2.02, 1.65, 0.35, title, 14, CYAN, bold=True)
        _text(slide, x + 0.22, 2.55, 2.18, 0.35, detail, 11, WHITE, align=PP_ALIGN.CENTER)
    _panel(slide, 0.7, 3.75, 5.75, 2.15)
    _text(slide, 1.0, 4.05, 5.1, 0.35, "WHAT IS WORKING NOW", 13, CYAN, bold=True)
    _bullets(slide, 1.0, 4.5, 5.0, 1.15, [
        "31 automated tests + lint gate",
        "Checksum-verified real candidate weights",
        "Fully local dashboard and CLI pipeline",
    ], font=13)
    _panel(slide, 6.85, 3.75, 5.75, 2.15)
    _text(slide, 7.15, 4.05, 5.1, 0.35, "RELEASE GATES", 13, AMBER, bold=True)
    _bullets(slide, 7.15, 4.5, 5.0, 1.15, [
        "Fuse corresponding raw-PCAP packet evidence",
        "Hold out captures and unseen attack families",
        "Quantize + pilot calibration for target network",
    ], font=13)
    _text(slide, 0.8, 6.5, 11.8, 0.45, "AEGIS gives defenders time: simulate the trajectory, understand the cause, investigate the exact flows.", 16, WHITE, bold=True, align=PP_ALIGN.CENTER)


def _heading(slide, text: str) -> None:
    _text(slide, 0.7, 0.92, 11.9, 0.55, text, 25, WHITE, bold=True)


def _text(slide, x, y, w, h, text, size, color, *, bold=False, align=PP_ALIGN.LEFT):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    paragraph = frame.paragraphs[0]
    paragraph.text = text
    paragraph.alignment = align
    paragraph.font.name = "Aptos"
    paragraph.font.size = Pt(size)
    paragraph.font.bold = bold
    paragraph.font.color.rgb = color
    return box


def _bullets(slide, x, y, w, h, items, *, font=14):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.clear()
    for index, item in enumerate(items):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        paragraph.text = f"•  {item}"
        paragraph.font.name = "Aptos"
        paragraph.font.size = Pt(font)
        paragraph.font.color.rgb = WHITE
        paragraph.space_after = Pt(9)
    return box


def _panel(slide, x, y, w, h):
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = PANEL
    shape.line.color.rgb = RGBColor(38, 62, 73)
    shape.line.width = Pt(1)
    return shape


def _pill(slide, x, y, w, label):
    shape = _panel(slide, x, y, w, 0.52)
    shape.line.color.rgb = CYAN
    _text(slide, x, y + 0.11, w, 0.26, label, 10, CYAN, bold=True, align=PP_ALIGN.CENTER)


def _line(slide, x, y, w, color):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Pt(1))
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()


def _bar(slide, x, bottom, width, value, color):
    height = value * 3.1
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(bottom - height), Inches(width), Inches(height))
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()


def _metric(slide, x, y, value, label, color):
    _text(slide, x, y, 1.6, 0.5, value, 25, color, bold=True, align=PP_ALIGN.CENTER)
    _text(slide, x, y + 0.52, 1.6, 0.4, label, 10, MUTED, align=PP_ALIGN.CENTER)


if __name__ == "__main__":
    main()

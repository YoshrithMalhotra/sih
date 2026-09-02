from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "submission" / "AEGIS-Architecture.pdf"
NAVY = colors.HexColor("#071117")
PANEL = colors.HexColor("#0E1F27")
CYAN = colors.HexColor("#36E0D0")
AMBER = colors.HexColor("#F4B860")
WHITE = colors.HexColor("#EBF4F6")
MUTED = colors.HexColor("#96ACB5")


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    styles = _styles()
    document = SimpleDocTemplate(
        str(OUTPUT), pagesize=A4,
        leftMargin=16 * mm, rightMargin=16 * mm,
        topMargin=18 * mm, bottomMargin=15 * mm,
        title="AEGIS Architecture — SIH26153",
        author="[TEAM NAME]",
    )
    story = _page_one(styles) + [PageBreak()] + _page_two(styles)
    document.build(story, onFirstPage=_decorate, onLaterPages=_decorate)
    print(f"wrote 2-page architecture document to {OUTPUT}")


def _page_one(styles):
    return [
        Paragraph("AEGIS — Predictive Network Defence", styles["title"]),
        Paragraph("SIH26153 · National Technical Research Organisation", styles["eyebrow"]),
        Spacer(1, 3 * mm),
        Paragraph("Objective", styles["h1"]),
        Paragraph(
            "AEGIS learns a distribution over future network states instead of classifying isolated flows. "
            "Given C observed time windows, it rolls P(S<sub>t+1</sub> | S<sub>t-C+1:t</sub>) forward K times "
            "and returns an infiltration-risk timeline, attack stages, uncertainty and analyst-facing explanations.",
            styles["body"],
        ),
        Spacer(1, 3 * mm),
        Paragraph("End-to-end data plane", styles["h1"]),
        _flow_table(styles),
        Spacer(1, 3 * mm),
        Paragraph("Canonical network state", styles["h1"]),
        Paragraph(
            "Each fixed UTC window combines both levels required by the statement. Missing time intervals are explicit "
            "zero states, so elapsed time is never compressed. Dataset-specific mappings cannot alter the canonical schema.",
            styles["body"],
        ),
        Spacer(1, 2 * mm),
        _two_column_table(
            styles,
            "FLOW LEVEL",
            "Endpoints and ports; protocol; SYN, ACK, FIN, RST, PSH and URG ratios; bytes; packets; duration; "
            "IAT mean/variance/max; bidirectional ratio.",
            "PACKET LEVEL",
            "TTL/session variance; TCP window; IP fragmentation; payload mean/std/p95; retransmission rate; "
            "sequential and randomized scan signatures.",
        ),
        Spacer(1, 3 * mm),
        Paragraph("Ingestion controls", styles["h1"]),
        Paragraph(
            "PCAP and PCAPNG are decoded as bounded streams for Ethernet, Linux cooked capture, IPv4 and IPv6. "
            "Inputs enforce timezone-aware chronological order and configurable file, packet, flow and window limits. "
            "Large CIC files use bounded external sorting; embedded duplicate headers and unknown labels are rejected or handled explicitly.",
            styles["body"],
        ),
    ]


def _page_two(styles):
    return [
        Paragraph("Learned world model and evaluation", styles["title"]),
        Paragraph("Probabilistic multi-step dynamics · offline deployment", styles["eyebrow"]),
        Spacer(1, 3 * mm),
        Paragraph("Model", styles["h1"]),
        _model_table(styles),
        Spacer(1, 3 * mm),
        Paragraph("Leakage-safe training", styles["h1"]),
        Paragraph(
            "Normalization, class weights and optimizer updates use training windows only. Validation controls early stopping, "
            "temperature calibration and the operational risk threshold. Test targets are strictly later and never overlap. "
            "Every horizon reports precision, recall, F1, false-positive rate, Brier score, stage accuracy and state error. "
            "Logistic regression receives the identical canonical feature vector at the same forecast origin.",
            styles["body"],
        ),
        Spacer(1, 3 * mm),
        Paragraph("Interpretability and analyst workflow", styles["h1"]),
        Paragraph(
            "Signed gradient × input attribution ranks which observed traffic statistics push each future risk up or down. "
            "AEGIS traces these state drivers back to recent raw flows and displays endpoint, port, protocol, score and concrete reasons. "
            "The local console accepts PCAP/PCAPNG or CSV and shows the K-step timeline, stages, attributions, flagged flows and benchmark report.",
            styles["body"],
        ),
        Spacer(1, 3 * mm),
        Paragraph("Artifacts and deployment", styles["h1"]),
        _two_column_table(
            styles,
            "REPRODUCIBLE",
            "Versioned JSON config, deterministic seed, train-only scaler, PyTorch state dictionary, exact feature/stage ordering, "
            "training history and dataset hashes.",
            "TAMPER EVIDENT",
            "SHA-256 verified weights, schema/version rejection, offline runtime, no cloud keys, and no autonomous blocking or host attribution.",
        ),
        Spacer(1, 3 * mm),
        Paragraph("Current evidence and release gates", styles["h1"]),
        Paragraph(
            "A chronological CIC-IDS2018 candidate reaches one-step F1 0.750 at FPR 0.050; the validation-tuned logistic baseline "
            "reaches F1 0.250 at FPR 0.008. This is not a release claim: the flow CSV omits several packet fields and contains one mapped "
            "attack stage. Release weights require raw-PCAP fusion, reviewed event-stage timelines, held-out captures/attack families, "
            "cross-dataset testing and confidence intervals.",
            styles["body"],
        ),
    ]


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", parent=base["Title"], fontName="Helvetica-Bold", fontSize=22, leading=25, textColor=WHITE, alignment=TA_CENTER, spaceAfter=3),
        "eyebrow": ParagraphStyle("eyebrow", parent=base["Normal"], fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=CYAN, alignment=TA_CENTER),
        "h1": ParagraphStyle("h1", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11, leading=13, textColor=CYAN, spaceBefore=2, spaceAfter=4),
        "body": ParagraphStyle("body", parent=base["BodyText"], fontName="Helvetica", fontSize=8.4, leading=11.2, textColor=WHITE),
        "cell_head": ParagraphStyle("cell_head", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=7.5, leading=9, textColor=AMBER, alignment=TA_CENTER),
        "cell": ParagraphStyle("cell", parent=base["BodyText"], fontName="Helvetica", fontSize=7.2, leading=9, textColor=WHITE, alignment=TA_CENTER),
    }


def _flow_table(styles):
    data = [[
        Paragraph("PCAP / PCAPNG<br/>Flow CSV", styles["cell"]),
        Paragraph("→", styles["cell_head"]),
        Paragraph("Canonical<br/>TrafficRecord", styles["cell"]),
        Paragraph("→", styles["cell_head"]),
        Paragraph("27-D UTC<br/>NetworkState", styles["cell"]),
        Paragraph("→", styles["cell_head"]),
        Paragraph("LSTM<br/>K-step rollout", styles["cell"]),
        Paragraph("→", styles["cell_head"]),
        Paragraph("Risk · stage<br/>drivers · flows", styles["cell"]),
    ]]
    table = Table(data, colWidths=[29 * mm, 7 * mm, 29 * mm, 7 * mm, 29 * mm, 7 * mm, 29 * mm, 7 * mm, 29 * mm], rowHeights=[16 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#263E49")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2),
    ]))
    return table


def _two_column_table(styles, left_title, left, right_title, right):
    data = [[
        [Paragraph(left_title, styles["cell_head"]), Spacer(1, 2 * mm), Paragraph(left, styles["cell"])],
        [Paragraph(right_title, styles["cell_head"]), Spacer(1, 2 * mm), Paragraph(right, styles["cell"])],
    ]]
    table = Table(data, colWidths=[86 * mm, 86 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#263E49")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#263E49")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    return table


def _model_table(styles):
    entries = [
        ("ENCODE", "12 observed states", "LSTM context representation"),
        ("SIMULATE", "5 autoregressive steps", "Predicted state feeds next step"),
        ("DISTRIBUTION", "μ + diagonal log σ²", "Gaussian state negative log-likelihood"),
        ("TASK HEADS", "Risk + 6 stages", "Joint BCE and cross-entropy objectives"),
    ]
    data = [[Paragraph(a, styles["cell_head"]), Paragraph(b, styles["cell"]), Paragraph(c, styles["cell"])] for a, b, c in entries]
    table = Table(data, colWidths=[35 * mm, 55 * mm, 82 * mm], rowHeights=[10 * mm] * len(data))
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PANEL),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#263E49")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    return table


def _decorate(canvas, document):
    canvas.saveState()
    canvas.setFillColor(NAVY)
    canvas.rect(0, 0, A4[0], A4[1], stroke=0, fill=1)
    canvas.setFillColor(CYAN)
    canvas.rect(0, A4[1] - 5 * mm, A4[0], 1.2 * mm, stroke=0, fill=1)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(16 * mm, 8 * mm, "AEGIS · SIH26153 · [TEAM NAME] · [INSTITUTE]")
    canvas.drawRightString(A4[0] - 16 * mm, 8 * mm, f"{document.page}")
    canvas.restoreState()


if __name__ == "__main__":
    main()

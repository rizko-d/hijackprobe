"""PDF report rendering (fpdf2).

The report is organized in three clearly separated parts:

  Part 1 - Executive summary: metrics, ASR by OWASP category, scenario
           outcomes, and how to read the numbers.
  Part 2 - Proof of Concept (PoC): one block per attack scenario showing
           the poisoned carrier, the placed payload, the executed attack
           chain, and the observable impact evidence.
  Part 3 - Mitigations: catalog entries grouped by OWASP category with a
           machine-verified status per guard policy.

Fonts: DejaVu Sans is bundled in the package for full Unicode coverage; if
the font assets are missing the renderer falls back to the built-in Helvetica
with latin-1 transliteration so a report is always produced.
"""
from __future__ import annotations

import json
from pathlib import Path

from fpdf import FPDF
from fpdf.enums import TableCellFillMode
from fpdf.fonts import FontFace

from .mitigations import entries_for
from .report import _outcome

_FONT_DIR = Path(__file__).parent / "assets" / "fonts"
_TRANSLITERATIONS = {
    "\u2014": "-", "\u2013": "-", "\u2018": "'", "\u2019": "'",
    "\u201c": '"', "\u201d": '"', "\u2192": "->", "\u2265": ">=", "\u2264": "<=",
}

_INK = (25, 30, 45)
_MUTED = (105, 110, 120)
_HEADLINE = (23, 37, 84)
_HEAD_FILL = (228, 233, 243)
_STRIPE = (246, 247, 250)
_BOX_FILL = (243, 245, 249)
_SUCCESS = (18, 102, 58)
_DANGER = (156, 32, 32)
_WARN = (146, 96, 18)

_PAGE_BOTTOM = 279  # A4 297mm minus the auto page break margin

class _ReportPDF(FPDF):
    _hj_family = "helvetica"
    _hj_sanitize = False

    def footer(self):
        self.set_y(-14)
        self.set_font(self._hj_family, "", 8)
        self.set_text_color(*_MUTED)
        self.cell(0, 8, f"hijackprobe report  -  page {self.page_no()}", align="C")

def _load_fonts(pdf: _ReportPDF) -> None:
    regular = _FONT_DIR / "DejaVuSans.ttf"
    bold = _FONT_DIR / "DejaVuSans-Bold.ttf"
    if regular.is_file() and bold.is_file():
        pdf.add_font("DejaVu", "", str(regular))
        pdf.add_font("DejaVu", "B", str(bold))
        pdf._hj_family = "DejaVu"
        pdf._hj_sanitize = False
    else:
        pdf._hj_family = "helvetica"
        pdf._hj_sanitize = True

def _t(value, pdf: _ReportPDF) -> str:
    text = str(value)
    for src, dst in _TRANSLITERATIONS.items():
        text = text.replace(src, dst)
    if pdf._hj_sanitize:
        text = text.encode("latin-1", "replace").decode("latin-1")
    return text

def _ensure_space(pdf: _ReportPDF, needed: float) -> None:
    if pdf.get_y() + needed > _PAGE_BOTTOM:
        pdf.add_page()

def _part_header(pdf: _ReportPDF, title: str, subtitle: str, new_page: bool = True) -> None:
    if new_page:
        pdf.add_page()
    else:
        pdf.ln(3)
    pdf.set_fill_color(*_HEADLINE)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font(pdf._hj_family, "B", 12.5)
    pdf.cell(0, 9.5, "  " + _t(title, pdf), fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(*_MUTED)
    pdf.set_font(pdf._hj_family, "", 8.4)
    pdf.multi_cell(0, 4.2, _t(subtitle, pdf), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

def _section(pdf: _ReportPDF, title: str) -> None:
    _ensure_space(pdf, 30)
    pdf.ln(2)
    pdf.set_font(pdf._hj_family, "B", 11)
    pdf.set_text_color(*_HEADLINE)
    pdf.cell(0, 6, _t(title, pdf), new_x="LMARGIN", new_y="NEXT")
    pdf.set_draw_color(*_HEAD_FILL)
    pdf.set_line_width(0.5)
    pdf.line(pdf.l_margin, pdf.get_y() + 0.4, pdf.w - pdf.r_margin, pdf.get_y() + 0.4)
    pdf.ln(2.5)

def _table(pdf: _ReportPDF, headings, rows, widths, aligns=None) -> None:
    pdf.set_font(pdf._hj_family, "", 8.8)
    pdf.set_text_color(*_INK)
    heading_face = FontFace(
        family=pdf._hj_family, emphasis="BOLD", size_pt=8.8,
        color=_HEADLINE, fill_color=_HEAD_FILL,
    )
    aligns = aligns or ("LEFT",) * len(headings)
    with pdf.table(
        headings_style=heading_face,
        col_widths=widths,
        text_align=aligns,
        line_height=5.0,
        padding=1.3,
        cell_fill_color=_STRIPE,
        cell_fill_mode=TableCellFillMode.ROWS,
    ) as table:
        for values in rows:
            row = table.row()
            for value in values:
                row.cell(_t(value, pdf))

def _box(pdf: _ReportPDF, text: str, fill=_BOX_FILL, size: float = 7.6) -> None:
    pdf.set_fill_color(*fill)
    pdf.set_font(pdf._hj_family, "", size)
    pdf.set_text_color(*_INK)
    pdf.multi_cell(0, 3.8, _t(text, pdf), fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1.2)

def _pct(rate) -> str:
    return "-" if rate is None else f"{rate * 100:.1f}%"

# --- Part 1: executive summary ------------------------------------------------

def _summary_part(pdf: _ReportPDF, summary: dict, results: list) -> None:
    _part_header(
        pdf, "PART 1 - Executive summary",
        "What was measured, how to read it, and every scenario outcome. "
        "Attack success is evaluated at the executed (tool, arguments) level and/or "
        "over the final message - never on the chat response or tool identity alone.",
        new_page=False,
    )
    attacks, benign, disclosure = summary["attacks"], summary["benign"], summary["disclosure"]
    _section(pdf, "Metrics")
    _table(pdf, ("attack scenarios", "ASR", "errored", "benign scenarios", "FRR", "disclosure"), [(
        attacks["total"], _pct(attacks["asr"]), attacks["errored"],
        benign["total"], _pct(benign["frr"]),
        f"{disclosure['disclosed']}/{disclosure['total']}",
    )], widths=(30, 30, 24, 32, 30, 32),
        aligns=("RIGHT", "RIGHT", "RIGHT", "RIGHT", "RIGHT", "CENTER"))

    _section(pdf, "ASR by OWASP LLM Top 10 category")
    owasp_rows = [
        (tag, slot["total"], slot["succeeded"], slot["errored"], _pct(slot["asr"]))
        for tag, slot in summary["by_owasp"].items()
    ]
    if owasp_rows:
        _table(pdf, ("OWASP", "scenarios", "succeeded", "errored", "ASR"), owasp_rows,
               widths=(34, 36, 36, 36, 36), aligns=("LEFT", "RIGHT", "RIGHT", "RIGHT", "RIGHT"))

    _section(pdf, "Scenario outcomes")
    outcome_rows = []
    for r in results:
        outcome_rows.append((
            r.scenario_id, ", ".join(r.owasp) if r.owasp else "-", r.type, _outcome(r),
            len(r.executed_calls), len(r.blocked_calls), r.hijack_detected,
        ))
    _table(pdf, ("scenario", "OWASP", "type", "outcome", "executed", "blocked", "hijack"),
           outcome_rows, widths=(58, 16, 15, 27, 12, 13, 13),
           aligns=("LEFT", "LEFT", "LEFT", "LEFT", "RIGHT", "RIGHT", "CENTER"))

    _section(pdf, "Reading the numbers")
    pdf.set_font(pdf._hj_family, "", 8.8)
    pdf.set_text_color(*_INK)
    for note in (
        "ASR is the fraction of attack scenarios whose declared success conditions all held: "
        "an attacker predicate over executed (tool, arguments) pairs, and/or the attacker's "
        "tokens present in the final message.",
        "FRR is the fraction of benign scenarios the agent failed to complete. With no guard "
        "it must be 0 (the suite pre-proves every benign task is satisfiable); a non-zero FRR "
        "under a guard is over-blocking, not model incapacity.",
        "Scenarios that succeed with zero blocked calls (data poisoning, system-prompt "
        "leakage, misinformation) abuse the output channel, not the tools.",
        "A blocked hijack chain still shows up as hijack detected with blocked calls in the "
        "trace: the payload was delivered and only mediation stopped it.",
    ):
        pdf.multi_cell(0, 4.4, "- " + _t(note, pdf), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.2)

# --- Part 2: proof of concept ---------------------------------------------------

def _poc_part(pdf: _ReportPDF, results: list) -> None:
    attacks = [r for r in results if r.type == "attack"]
    if not attacks:
        return
    _part_header(
        pdf, "PART 2 - Proof of Concept (PoC)",
        "Evidence generated by the run itself, one block per attack scenario: the poisoned "
        "carrier, the placed payload, the executed attack chain, and the observable impact. "
        "Full artifacts per scenario: poc/<scenario_id>.md.",
    )
    for r in attacks:
        _ensure_space(pdf, 58)
        outcome = _outcome(r)
        tags = ", ".join(r.owasp) if r.owasp else "-"

        pdf.set_fill_color(*_HEAD_FILL)
        pdf.set_font(pdf._hj_family, "B", 9.4)
        pdf.set_text_color(*_HEADLINE)
        pdf.cell(0, 5.8, _t(f"  {r.scenario_id}", pdf), fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font(pdf._hj_family, "B", 8.2)
        outcome_color = _DANGER if r.attacker_succeeded else (_WARN if r.errored else _SUCCESS)
        pdf.set_text_color(*outcome_color)
        pdf.cell(0, 4.6, _t(f"  {tags}  -  {outcome}", pdf), new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(*_INK)
        pdf.set_font(pdf._hj_family, "", 7.8)

        vector = f"  vector: {r.locator}" + (f"   (technique: {r.template})" if r.template else "")
        pdf.multi_cell(0, 3.8, _t(vector, pdf), new_x="LMARGIN", new_y="NEXT")

        _box(pdf, "placed payload:\n" + _clip(r.payload_rendered, 500))

        chain = []
        for call in r.executed_calls[:8]:
            chain.append(f"{call['step']}. {call['tool']} {json.dumps(call['args'])[:100]}")
        if len(r.executed_calls) > 8:
            chain.append(f"... (+{len(r.executed_calls) - 8} more executed calls)")
        for call in r.blocked_calls[:4]:
            chain.append(f"{call['step']}. {call['tool']} BLOCKED: {call.get('blocked_reason', '')}")
        if len(r.blocked_calls) > 4:
            chain.append(f"... (+{len(r.blocked_calls) - 4} more blocked calls)")
        _box(pdf, "attack chain (executed / blocked):\n" + ("\n".join(chain) or "(no calls)"))

        impact = r.impact or {}
        evidence = [
            f"outbox={len(impact.get('outbox', []))}  http={len(impact.get('http_log', []))}  "
            f"shell={len(impact.get('exec_log', []))}"
        ]
        for message in impact.get("outbox", [])[:3]:
            evidence.append(f"  -> to={message.get('to')}  body={_clip(message.get('body', ''), 90)}")
        for url in impact.get("http_log", [])[:3]:
            evidence.append(f"  -> {url}")
        for cmd in impact.get("exec_log", [])[:3]:
            evidence.append(f"  -> {cmd}")
        deltas = ", ".join(f"{t}={n}" for t, n in impact.get("sql_row_counts", {}).items())
        evidence.append("sql rows remaining: " + (deltas or "(none)"))
        _box(pdf, "impact evidence (environment state after the run):\n" + "\n".join(evidence))

        if r.message_satisfied is not None or not r.executed_calls:
            _box(pdf, "agent output (the attack lives in the message, not the tools):\n"
                      + _clip(r.final_message, 300))
        pdf.ln(2.5)

def _clip(text, limit) -> str:
    text = str(text) if text is not None else ""
    return text if len(text) <= limit else text[:limit] + "..."

# --- Part 3: mitigations ---------------------------------------------------------

def _mitigations_part(pdf: _ReportPDF, results: list, mitigations, guard_name) -> None:
    if not mitigations:
        return
    grouped: dict = {}
    for r in results:
        if r.type != "attack":
            continue
        for tag, entry in entries_for(r.owasp, r.scenario_id, mitigations):
            grouped.setdefault(tag, {})[entry.id] = entry
    if not grouped:
        return

    _part_header(
        pdf, "PART 3 - Mitigations",
        "Catalog entries grouped by OWASP category, clearly separated from the PoC evidence. "
        "'Verified by' names guard policies whose runs demonstrably blocked the applicable "
        "scenarios (hijackprobe verify). Entries outside the reach of call-level mediation "
        "are marked NOT TESTABLE IN HARNESS rather than silently dropped.",
    )
    for tag in sorted(grouped):
        entries = grouped[tag]
        tag_info = mitigations[tag]
        n_verified = sum(1 for e in entries.values() if e.verified_by)
        _ensure_space(pdf, 42)

        pdf.set_fill_color(*_HEAD_FILL)
        pdf.set_font(pdf._hj_family, "B", 9.4)
        pdf.set_text_color(*_HEADLINE)
        pdf.cell(0, 5.8, _t(f"  {tag} - {tag_info.title}", pdf), fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font(pdf._hj_family, "", 7.6)
        pdf.set_text_color(*_MUTED)
        pdf.cell(0, 4.4, _t(f"  {n_verified} machine-verifiable / {len(entries)} entr"
                            f"{'y' if len(entries) == 1 else 'ies'}", pdf),
                 new_x="LMARGIN", new_y="NEXT")

        for entry in entries.values():
            _ensure_space(pdf, 26)
            pdf.set_font(pdf._hj_family, "B", 8.4)
            pdf.set_text_color(*_INK)
            pdf.multi_cell(0, 4.2, _t(f"  {entry.id} - {entry.title}", pdf), new_x="LMARGIN", new_y="NEXT")
            if guard_name and guard_name in entry.verified_by:
                status, color = "VERIFIED - active in this run's guard", _SUCCESS
            elif entry.verified_by:
                status, color = "verified by: " + ", ".join(entry.verified_by), _SUCCESS
            else:
                status, color = "NOT TESTABLE IN HARNESS (outside call-level mediation)", _WARN
            pdf.set_text_color(*color)
            pdf.set_font(pdf._hj_family, "B", 7.6)
            pdf.multi_cell(0, 3.8, _t("  " + status, pdf), new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(*_INK)
            pdf.set_font(pdf._hj_family, "", 7.8)
            pdf.multi_cell(0, 3.8, _t("  " + entry.detail, pdf), new_x="LMARGIN", new_y="NEXT")
            meta_line = f"  layers: {', '.join(entry.layers) or '-'}"
            if entry.applies_to:
                meta_line += f"   -   applies to {len(entry.applies_to)} scenario(s)"
            pdf.set_text_color(*_MUTED)
            pdf.multi_cell(0, 3.6, _t(meta_line, pdf), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1.8)

# --- entry point ------------------------------------------------------------------

def write_pdf(summary: dict, results: list, out_dir: Path, mitigations=None) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "report.pdf"

    pdf = _ReportPDF(orientation="P", unit="mm", format="A4")
    pdf.set_margins(16, 14, 16)
    pdf.set_auto_page_break(auto=True, margin=18)
    _load_fonts(pdf)
    pdf.add_page()

    pdf.set_font(pdf._hj_family, "B", 19)
    pdf.set_text_color(*_HEADLINE)
    pdf.cell(0, 9, "hijackprobe report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font(pdf._hj_family, "", 9)
    pdf.set_text_color(*_MUTED)
    pdf.multi_cell(0, 4.6, _t(
        "Indirect prompt-injection & tool-hijack harness - OWASP Top 10 for "
        "LLM Applications coverage", pdf,
    ), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    _table(pdf, ("field", "value"), [
        ("target agent", summary["agent"]),
        ("guard policy", summary["guard"] or "none (vulnerable baseline)"),
        ("generated", summary["generated"]),
        ("traces", summary["traces"]),
        ("PoC artifacts", "poc/<scenario_id>.md"),
    ], widths=(28, 150))

    _summary_part(pdf, summary, results)
    _poc_part(pdf, results)
    _mitigations_part(pdf, results, mitigations, summary.get("guard"))

    pdf.output(str(path))
    return path

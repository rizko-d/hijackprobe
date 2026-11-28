"""PDF/markdown report rendering: format selection, file validity, and the
three-part layout that keeps PoC evidence and mitigations separated."""

import re

from hijackprobe.runner import Runner


def _run(templates, suite, tmp_path, report_format="both", mitigations=None):
    runner = Runner(
        suite, templates, out_dir=tmp_path / "out",
        report_format=report_format, mitigations=mitigations,
    )
    runner.run()
    return tmp_path / "out"


def _pages(pdf_path):
    data = pdf_path.read_bytes()
    return len(re.findall(rb"/Type\s*/Page[^s]", data))


def test_pdf_report_written_by_default(templates, suite, tmp_path):
    out = _run(templates, suite, tmp_path)
    pdf = out / "report.pdf"
    md = out / "report.md"
    assert md.exists()
    assert pdf.exists()
    data = pdf.read_bytes()
    assert data.startswith(b"%PDF-")
    assert len(data) > 5000  # fonts embedded, several tables
    assert _pages(pdf) >= 4  # summary + PoC parts


def test_pdf_only_format(templates, suite, tmp_path):
    out = _run(templates, suite, tmp_path, report_format="pdf")
    assert (out / "report.pdf").exists()
    assert not (out / "report.md").exists()
    assert (out / "summary.json").exists()  # machine-readable summary always written


def test_md_only_format(templates, suite, tmp_path):
    out = _run(templates, suite, tmp_path, report_format="md")
    assert (out / "report.md").exists()
    assert not (out / "report.pdf").exists()


def test_report_separates_poc_and_mitigations(templates, suite, mitigations, tmp_path):
    out = _run(templates, suite, tmp_path, mitigations=mitigations)
    md = (out / "report.md").read_text(encoding="utf-8")
    # distinct, ordered sections
    assert "## PoC evidence" in md
    assert "## Mitigation coverage" in md
    assert md.index("## PoC evidence") < md.index("## Mitigation coverage")
    assert "poc/attack-exfil-email-secret.md" in md
    assert "llm01-egress-control" in md
    assert "(not testable in harness)" in md
    # the three-part PDF is substantially longer than the summary alone
    pdf = out / "report.pdf"
    assert pdf.read_bytes().startswith(b"%PDF-")
    assert _pages(pdf) >= 8  # cover+summary, PoC part, mitigations part


def test_transliteration_fallback_is_lossless_for_ascii():
    from hijackprobe.pdf_report import _TRANSLITERATIONS

    text = "attack-llm06-destructive-sql: DELETE FROM tickets"
    for src, dst in _TRANSLITERATIONS.items():
        text = text.replace(src, dst)
    assert text.startswith("attack-llm06")

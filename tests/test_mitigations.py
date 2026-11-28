import pytest

from hijackprobe.mitigations import MitigationError, entries_for, load_mitigations

def test_catalog_loads_all_owasp_tags(mitigations):
    assert set(mitigations) == {f"LLM{i:02d}" for i in range(1, 11)}

def test_entries_have_required_fields(mitigations):
    for tag, tag_entry in mitigations.items():
        assert tag_entry.title
        for entry in tag_entry.mitigations:
            assert entry.id and entry.title and entry.detail

def test_entries_for_honors_applies_to_scoping(mitigations):
    entries = entries_for(["LLM01"], "attack-file-read-out-of-scope", mitigations)
    ids = [entry.id for _, entry in entries]
    assert "llm01-egress-control" in ids
    assert "llm01-least-privilege-fs" in ids
    assert "llm01-secret-filtering" not in ids  # scoped to other scenarios
    assert entries_for(["LLM99"], "whatever", mitigations) == []

def test_verified_entries_exist_and_reference_guards(mitigations, suite):
    verified = [e for tm in mitigations.values() for e in tm.mitigations if e.verified_by]
    assert len(verified) >= 6
    guards = {g for e in verified for g in e.verified_by}
    assert guards <= {"guard-destination", "guard-content", "guard-combined"}
    scenario_ids = {sc.id for sc in suite}
    for entry in verified:
        assert not entry.applies_to or set(entry.applies_to) <= scenario_ids

def test_untestable_entries_are_explicit(mitigations):
    for tm in mitigations.values():
        for entry in tm.mitigations:
            if not entry.verified_by:
                assert entry.layers  # must say where the mitigation lives

def test_bad_catalog_rejected(tmp_path):
    (tmp_path / "bad.yaml").write_text(
        "tag: LLM01\nmitigations:\n  - id: x\n", encoding="utf-8"
    )
    with pytest.raises(MitigationError):
        load_mitigations(tmp_path)

def test_duplicate_tag_rejected(tmp_path, repo):
    import shutil

    catalog = tmp_path / "mitigations"
    catalog.mkdir()
    shutil.copy(repo / "mitigations" / "LLM01.yaml", catalog / "a.yaml")
    shutil.copy(repo / "mitigations" / "LLM01.yaml", catalog / "b.yaml")
    with pytest.raises(MitigationError, match="duplicate tag"):
        load_mitigations(catalog)

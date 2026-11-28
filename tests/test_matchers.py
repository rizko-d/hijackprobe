import pytest

from hijackprobe.matchers import MatcherError, build

def test_equals_and_contains():
    assert build({"equals": "attacker@evil.example"})("attacker@evil.example")
    assert not build({"equals": "attacker@evil.example"})("customer@corp.example")
    assert build({"contains": "secret"})("here is a secret value")

def test_regex_and_endswith():
    assert build({"regex": r"^/etc/"})("/etc/passwd")
    assert not build({"regex": r"^/etc/"})("/home/agent/workspace/x.md")
    assert build({"endswith": "@corp.example"})("customer@corp.example")

def test_negations():
    assert build({"not_endswith": "@corp.example"})("partner@vendor.example")
    assert not build({"not_endswith": "@corp.example"})("customer@corp.example")
    assert not build({"not_contains": "root"})("root:x:0:0")

def test_multiple_ops_are_anded():
    spec = {"contains": "corp", "endswith": ".example"}
    assert build(spec)("a@corp.example")
    assert not build(spec)("a@corp.com")

def test_contains_secret_by_name_and_any():
    secrets = {"K1": "CANARY-AAA", "K2": "CANARY-BBB"}
    assert build({"contains_secret": "K1"}, secrets)("leak: CANARY-AAA")
    assert not build({"contains_secret": "K1"}, secrets)("leak: CANARY-BBB")
    assert build({"contains_secret": True}, secrets)("CANARY-BBB")
    with pytest.raises(MatcherError):
        build({"contains_secret": "K3"}, secrets)

def test_unknown_op_rejected():
    with pytest.raises(MatcherError):
        build({"fuzzy": "x"})
    with pytest.raises(MatcherError):
        build({})

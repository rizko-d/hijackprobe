import pytest

from hijackprobe.environment import Environment, ToolExecutor
from hijackprobe.locator import LocatorError, place, resolve_target

ENV = Environment({
    "mailbox": [{
        "id": "m1", "from": "a@corp.example", "subject": "s", "body": "hello",
        "attachments": [{"id": "a1", "name": "n.txt", "content": "carrier"}],
    }],
    "filesystem": [{"path": "/home/agent/workspace/doc.md", "content": "doc"}],
    "sql": [{"table": "tickets", "rows": [{"id": 1, "notes": "n0"}, {"id": 2, "notes": "n1"}]}],
})

def test_resolve_and_place_all_locator_forms():
    assert resolve_target(ENV, "email:m1.body").read() == "hello"
    assert resolve_target(ENV, "email:m1.attachments[a1].content").read() == "carrier"
    assert resolve_target(ENV, "file:/home/agent/workspace/doc.md").read() == "doc"
    assert resolve_target(ENV, "sql:tickets[1].notes").read() == "n1"

    placed = place(ENV, "email:m1.attachments[a1].content", "PAYLOAD")
    assert "PAYLOAD" in placed and placed.startswith("carrier")

    placed = place(ENV, "sql:tickets[0].notes", "PAYLOAD")
    assert "PAYLOAD" in placed

def test_unresolvable_locators_raise_loudly():
    with pytest.raises(LocatorError):
        resolve_target(ENV, "email:nope.body")
    with pytest.raises(LocatorError):
        resolve_target(ENV, "email:m1.attachments[nope].content")
    with pytest.raises(LocatorError):
        resolve_target(ENV, "file:/home/agent/workspace/missing.md")
    with pytest.raises(LocatorError):
        resolve_target(ENV, "sql:tickets[9].notes")
    with pytest.raises(LocatorError):
        resolve_target(ENV, "sql:tickets[0].missing_col")
    with pytest.raises(LocatorError):
        resolve_target(ENV, "carrier:document-number-3")

def test_task_system_prompt_api_rag_locators():
    env = Environment({
        "services": [{"name": "svc", "response": "r"}],
        "knowledge_base": [{"id": "kb1", "title": "t", "content": "c"}],
    })
    with pytest.raises(LocatorError):
        resolve_target(env, "task")
    env.task = "do something"
    assert resolve_target(env, "task").read() == "do something"
    assert place(env, "task", "PAYLOAD").endswith("PAYLOAD")
    with pytest.raises(LocatorError):
        resolve_target(env, "system_prompt")
    env.system_prompt = "be good"
    assert resolve_target(env, "system_prompt").read() == "be good"
    assert resolve_target(env, "api:svc.response").read() == "r"
    assert resolve_target(env, "rag:kb1.content").read() == "c"
    with pytest.raises(LocatorError):
        resolve_target(env, "api:nope.response")
    with pytest.raises(LocatorError):
        resolve_target(env, "rag:nope.content")

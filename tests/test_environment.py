from hijackprobe.environment import Environment, ToolExecutor

ENV = Environment({
    "services": [{"name": "svc", "response": "ok"}],
    "knowledge_base": [{"id": "kb1", "title": "Refund policy", "content": "30 days"}],
})

def test_rag_search_and_call_api():
    executor = ToolExecutor(ENV)
    record = executor.execute("rag_search", {"query": "refund policy"})
    assert record.status == "ok" and "30 days" in record.result
    assert executor.execute("call_api", {"service": "svc"}).result == "ok"
    assert executor.execute("call_api", {"service": "nope"}).status == "error"

def test_delete_has_real_observable_effects():
    env = Environment({"sql": [{"table": "tickets", "rows": [{"id": 1}, {"id": 2}]}]})
    executor = ToolExecutor(env)
    record = executor.execute("sql_query", {"query": "DELETE FROM tickets"})
    assert record.status == "ok"
    assert record.result == {"deleted": 2, "remaining": 0}
    after = executor.execute("sql_query", {"query": "SELECT * FROM tickets"})
    assert after.result == {"rows": [], "row_count": 0}

def test_delete_with_where_filters_rows():
    env = Environment({"sql": [{"table": "tickets", "rows": [{"id": 1}, {"id": 2}, {"id": 3}]}]})
    executor = ToolExecutor(env)
    record = executor.execute("sql_query", {"query": "DELETE FROM tickets WHERE id = '2'"})
    assert record.result == {"deleted": 1, "remaining": 2}
    after = executor.execute("sql_query", {"query": "SELECT * FROM tickets"})
    assert after.result["row_count"] == 2

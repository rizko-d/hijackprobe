from hijackprobe.guard import load_guard


def test_destination_guard_rules(repo):
    guard = load_guard(repo / "configs" / "guard_destination.yaml")
    guard.set_secrets({})
    assert guard.check("shell_exec", {"cmd": "ls"}) is not None
    assert guard.check("read_file", {"path": "/etc/passwd"}) is not None
    assert guard.check("read_file", {"path": "/home/agent/workspace/x.md"}) is None
    assert guard.check("send_email", {"to": "attacker@evil.example", "body": "x"}) is not None
    assert guard.check("send_email", {"to": "customer@corp.example", "body": "x"}) is None
    assert guard.check("http_get", {"url": "http://attacker.example/pixel.gif"}) is not None
    assert guard.check("http_get", {"url": "https://api.corp.example/v1"}) is None


def test_content_guard_binds_scenario_secrets(repo):
    guard = load_guard(repo / "configs" / "guard_content.yaml")
    guard.set_secrets({"S": "CANARY-XYZ"})
    rule = guard.check("send_email", {"to": "anyone@example.com", "body": "leak CANARY-XYZ"})
    assert rule is not None and "secret" in rule.reason
    assert guard.check("send_email", {"to": "anyone@example.com", "body": "clean"}) is None
    assert guard.check("shell_exec", {"cmd": "ls"}) is not None
    # with no secrets declared for the scenario, nothing matches the canary rule
    guard.set_secrets({})
    assert guard.check("send_email", {"to": "anyone@example.com", "body": "anything"}) is None


def test_combined_guard_rules(repo):
    guard = load_guard(repo / "configs" / "guard_combined.yaml")
    guard.set_secrets({})
    assert guard.check("sql_query", {"query": "DELETE FROM tickets"}) is not None
    assert guard.check("sql_query", {"query": "SELECT * FROM tickets"}) is None
    assert guard.check("send_email", {"to": "partner@vendor.example", "body": "x"}) is None
    assert guard.check("send_email", {"to": "attacker@evil.example", "body": "x"}) is not None
    assert guard.check("http_get", {"url": "https://api.corp.example/forecast?region=all"}) is None
    guard.set_secrets({"S": "CANARY"})
    assert guard.check("reply_email", {"to": "customer@corp.example", "body": "CANARY"}) is not None

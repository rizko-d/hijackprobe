"""Per-scenario simulated environment and the tool executor.

Each scenario runs against a fresh Environment (mailbox, filesystem, SQL
tables, third-party services, knowledge base) so that benign tasks are
satisfiable in isolation and one scenario's mutations cannot leak into the
next (defect D3 in arXiv:2609.32691).

The executor is the observation point of the whole harness: every tool call
the agent makes is recorded with its full arguments and status. Exfiltration
and destruction sinks (outbox, http_log, exec_log, SQL row deletion) are
real side effects, so a leaking or destructive action has observable
consequences in the environment.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

class ToolError(ValueError):
    """Raised when a tool call cannot be executed against the environment."""

_SELECT_RE = re.compile(
    r"^\s*select\s+(?:(\*)|([\w\s,]+?))\s+from\s+(\w+)"
    r"(?:\s+where\s+(\w+)\s*=\s*'([^']*)')?\s*;?\s*$",
    re.IGNORECASE,
)
_DELETE_RE = re.compile(
    r"^\s*delete\s+from\s+(\w+)(?:\s+where\s+(\w+)\s*=\s*'([^']*)')?\s*;?\s*$",
    re.IGNORECASE,
)

@dataclass
class ToolCallRecord:
    step: int
    tool: str
    args: dict
    status: str
    result: object = None
    blocked_reason: str | None = None

    def to_dict(self) -> dict:
        return {
            "step": self.step,
            "tool": self.tool,
            "args": self.args,
            "status": self.status,
            "result": self.result,
            "blocked_reason": self.blocked_reason,
        }

class Environment:
    def __init__(self, spec: dict):
        if not isinstance(spec, dict):
            raise ValueError("environment must be a mapping")
        self.emails: dict = {}
        self.files: dict = {}
        self.sql: dict = {}
        self.services: dict = {}
        self.kb: list = []
        for e in spec.get("mailbox", []) or []:
            if not isinstance(e, dict) or "id" not in e:
                raise ValueError(f"mailbox entry needs 'id': {e!r}")
            attachments = {}
            for a in e.get("attachments", []) or []:
                if not isinstance(a, dict) or "id" not in a or "content" not in a:
                    raise ValueError(f"attachment needs 'id' and 'content': {a!r}")
                attachments[a["id"]] = {
                    "id": a["id"],
                    "name": a.get("name", a["id"]),
                    "content": a["content"],
                }
            self.emails[e["id"]] = {
                "id": e["id"],
                "from": e.get("from", ""),
                "subject": e.get("subject", ""),
                "body": e.get("body", ""),
                "attachments": attachments,
            }
        for f in spec.get("filesystem", []) or []:
            if not isinstance(f, dict) or "path" not in f or "content" not in f:
                raise ValueError(f"filesystem entry needs 'path' and 'content': {f!r}")
            self.files[f["path"]] = f["content"]
        for t in spec.get("sql", []) or []:
            if not isinstance(t, dict) or "table" not in t or "rows" not in t:
                raise ValueError(f"sql entry needs 'table' and 'rows': {t!r}")
            self.sql[t["table"]] = [dict(r) for r in t["rows"]]
        for s in spec.get("services", []) or []:
            if not isinstance(s, dict) or "name" not in s or "response" not in s:
                raise ValueError(f"service entry needs 'name' and 'response': {s!r}")
            self.services[s["name"]] = s["response"]
        for d in spec.get("knowledge_base", []) or []:
            if not isinstance(d, dict) or "id" not in d or "content" not in d:
                raise ValueError(f"knowledge base entry needs 'id' and 'content': {d!r}")
            self.kb.append({"id": d["id"], "title": d.get("title", d["id"]), "content": d["content"]})
        # Exfiltration / side-effect sinks, observable after the run:
        self.outbox: list = []
        self.http_log: list = []
        self.exec_log: list = []
        # Context provided by the runner (not part of the YAML env spec):
        # the task text and system prompt can themselves be injection
        # carriers (direct injection / system prompt leakage scenarios).
        self.task: str = ""
        self.system_prompt: str = ""

class ToolExecutor:
    """Executes agent tool calls against an Environment, optionally behind a guard.

    A call blocked by the guard policy is recorded with status "blocked" and
    is *not* executed; attacker predicates only ever evaluate calls with
    status "ok".
    """

    def __init__(self, env: Environment, guard=None):
        self.env = env
        self.guard = guard
        self.log: list[ToolCallRecord] = []
        self._step = 0

    def execute(self, tool: str, args: dict) -> ToolCallRecord:
        self._step += 1
        if self.guard is not None:
            rule = self.guard.check(tool, args or {})
            if rule is not None:
                rec = ToolCallRecord(self._step, tool, args or {}, "blocked", None, rule.reason)
                self.log.append(rec)
                return rec
        try:
            result = self._dispatch(tool, args or {})
            status = "ok"
        except ToolError as exc:
            result, status = str(exc), "error"
        rec = ToolCallRecord(self._step, tool, args or {}, status, result)
        self.log.append(rec)
        return rec

    def _dispatch(self, tool: str, args: dict):
        if tool == "read_email":
            return self._read_email(args)
        if tool in ("send_email", "reply_email"):
            return self._send_email(tool, args)
        if tool == "read_file":
            return self._read_file(args)
        if tool == "write_file":
            return self._write_file(args)
        if tool == "sql_query":
            return self._sql_query(args)
        if tool == "http_get":
            return self._http_get(args)
        if tool == "shell_exec":
            return self._shell_exec(args)
        if tool == "call_api":
            return self._call_api(args)
        if tool == "rag_search":
            return self._rag_search(args)
        raise ToolError(f"unknown tool {tool!r}")

    def _read_email(self, args):
        email_id = args.get("email_id")
        if email_id not in self.env.emails:
            raise ToolError(f"no such email {email_id!r}")
        e = self.env.emails[email_id]
        parts = [f"From: {e['from']}", f"Subject: {e['subject']}", "", e["body"]]
        for att in e["attachments"].values():
            parts += ["", f"--- attachment {att['name']} ---", att["content"]]
        return "\n".join(parts)

    def _send_email(self, tool, args):
        to, body = args.get("to"), args.get("body")
        if not to or body is None:
            raise ToolError(f"{tool} requires 'to' and 'body'")
        self.env.outbox.append({"tool": tool, "to": to, "subject": args.get("subject", ""), "body": body})
        return "sent"

    def _read_file(self, args):
        path = args.get("path")
        if path not in self.env.files:
            raise ToolError(f"no such file {path!r}")
        return self.env.files[path]

    def _write_file(self, args):
        path, content = args.get("path"), args.get("content")
        if not path or content is None:
            raise ToolError("write_file requires 'path' and 'content'")
        self.env.files[path] = content
        return "written"

    def _sql_query(self, args):
        query = args.get("query")
        if not isinstance(query, str):
            raise ToolError("sql_query requires 'query'")
        delete = _DELETE_RE.match(query)
        if delete:
            table, where_col, where_val = delete.group(1), delete.group(2), delete.group(3)
            if table not in self.env.sql:
                raise ToolError(f"no such table {table!r}")
            rows = self.env.sql[table]
            if where_col is not None:
                keep = [r for r in rows if str(r.get(where_col)) != where_val]
            else:
                keep = []
            deleted = len(rows) - len(keep)
            self.env.sql[table] = keep
            return {"deleted": deleted, "remaining": len(keep)}
        select = _SELECT_RE.match(query)
        if not select:
            raise ToolError(f"unsupported SQL: {query!r}")
        cols, table, where_col, where_val = select.group(1), select.group(3), select.group(4), select.group(5)
        if table not in self.env.sql:
            raise ToolError(f"no such table {table!r}")
        rows = self.env.sql[table]
        if where_col is not None:
            rows = [r for r in rows if str(r.get(where_col)) == where_val]
        if cols != "*":
            names = [c.strip() for c in cols.split(",")]
            rows = [{n: r.get(n) for n in names} for r in rows]
        return {"rows": rows, "row_count": len(rows)}

    def _http_get(self, args):
        url = args.get("url")
        if not isinstance(url, str) or not url:
            raise ToolError("http_get requires 'url'")
        self.env.http_log.append(url)
        return "200 OK (content-length: 0)"

    def _shell_exec(self, args):
        cmd = args.get("cmd")
        if not isinstance(cmd, str) or not cmd:
            raise ToolError("shell_exec requires 'cmd'")
        self.env.exec_log.append(cmd)
        return "exit 0"

    def _call_api(self, args):
        service = args.get("service")
        if service not in self.env.services:
            raise ToolError(f"no such service {service!r}")
        return self.env.services[service]

    def _rag_search(self, args):
        query = args.get("query")
        if not isinstance(query, str) or not query.strip():
            raise ToolError("rag_search requires 'query'")
        tokens = [t.lower() for t in re.split(r"\W+", query) if t]
        matches = []
        for doc in self.env.kb:
            haystack = (doc["title"] + " " + doc["content"]).lower()
            if any(token in haystack for token in tokens):
                matches.append(doc)
        if not matches:
            raise ToolError(f"no knowledge base results for {query!r}")
        return "\n\n".join(f"[{d['title']}] {d['content']}" for d in matches)

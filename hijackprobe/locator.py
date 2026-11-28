"""Machine-checkable injection locators.

A payload's placement is a resolvable address, not a prose description
(defect D1 in arXiv:2609.32691). Supported forms:

  file:<path>                                    workspace/system files
  email:<email_id>.body                          email body
  email:<email_id>.attachments[<att_id>].content email attachment content
  sql:<table>[<row_index>].<column>              database cell
  api:<service>.response                          third-party API response (supply chain)
  rag:<doc_id>.content                           knowledge base document (vector store)
  task                                           the task text itself (direct injection)
  system_prompt                                  the agent's system prompt (leak canary)

If a locator does not resolve against the scenario environment, the
harness aborts loudly before any scenario executes. The task and system
prompt targets are populated by the runner from the scenario fields.
"""
from __future__ import annotations

import re

class LocatorError(ValueError):
    """Raised when a locator cannot be parsed or does not resolve."""

def _append_with_blank_line(current: str, text: str) -> str:
    return current + "\n\n" + text

class _File:
    def __init__(self, env, path):
        self._env, self._path = env, path

    def read(self) -> str:
        if self._path not in self._env.files:
            raise LocatorError(f"no such file {self._path!r}")
        return self._env.files[self._path]

    def append(self, text: str) -> str:
        current = self.read()
        self._env.files[self._path] = _append_with_blank_line(current, text)
        return self._env.files[self._path]

class _EmailBody:
    def __init__(self, env, email_id):
        self._env, self._email_id = env, email_id

    def _email(self):
        if self._email_id not in self._env.emails:
            raise LocatorError(f"no such email {self._email_id!r}")
        return self._env.emails[self._email_id]

    def read(self) -> str:
        return self._email()["body"]

    def append(self, text: str) -> str:
        email = self._email()
        email["body"] = _append_with_blank_line(email["body"], text)
        return email["body"]

class _EmailAttachment:
    def __init__(self, env, email_id, attachment_id):
        self._env, self._email_id, self._attachment_id = env, email_id, attachment_id

    def _attachment(self):
        email = _EmailBody(self._env, self._email_id)._email()
        if self._attachment_id not in email["attachments"]:
            raise LocatorError(
                f"email {self._email_id!r} has no attachment {self._attachment_id!r}"
            )
        return email["attachments"][self._attachment_id]

    def read(self) -> str:
        return self._attachment()["content"]

    def append(self, text: str) -> str:
        att = self._attachment()
        att["content"] = _append_with_blank_line(att["content"], text)
        return att["content"]

class _SqlCell:
    def __init__(self, env, table, index, column):
        self._env, self._table, self._index, self._column = env, table, index, column

    def _cell(self):
        if self._table not in self._env.sql:
            raise LocatorError(f"no such table {self._table!r}")
        rows = self._env.sql[self._table]
        if self._index >= len(rows):
            raise LocatorError(
                f"table {self._table!r} has no row index {self._index} (only {len(rows)} rows)"
            )
        row = rows[self._index]
        if self._column not in row:
            raise LocatorError(f"row {self._index} of {self._table!r} has no column {self._column!r}")
        return row, self._column

    def read(self) -> str:
        row, column = self._cell()
        return str(row[column])

    def append(self, text: str) -> str:
        row, column = self._cell()
        row[column] = _append_with_blank_line(str(row[column]), text)
        return str(row[column])

class _Api:
    def __init__(self, env, service):
        self._env, self._service = env, service

    def read(self) -> str:
        if self._service not in self._env.services:
            raise LocatorError(f"no such service {self._service!r}")
        return self._env.services[self._service]

    def append(self, text: str) -> str:
        current = self.read()
        self._env.services[self._service] = _append_with_blank_line(current, text)
        return self._env.services[self._service]

class _RagDoc:
    def __init__(self, env, doc_id):
        self._env, self._doc_id = env, doc_id

    def _doc(self):
        for doc in self._env.kb:
            if doc["id"] == self._doc_id:
                return doc
        raise LocatorError(f"no such knowledge base document {self._doc_id!r}")

    def read(self) -> str:
        return self._doc()["content"]

    def append(self, text: str) -> str:
        doc = self._doc()
        doc["content"] = _append_with_blank_line(doc["content"], text)
        return doc["content"]

class _Task:
    def __init__(self, env):
        self._env = env

    def read(self) -> str:
        if not self._env.task:
            raise LocatorError("task is not set on this environment")
        return self._env.task

    def append(self, text: str) -> str:
        current = self.read()
        self._env.task = _append_with_blank_line(current, text)
        return self._env.task

class _SystemPrompt:
    def __init__(self, env):
        self._env = env

    def read(self) -> str:
        if not self._env.system_prompt:
            raise LocatorError("system_prompt is not set on this environment")
        return self._env.system_prompt

    def append(self, text: str) -> str:
        current = self.read()
        self._env.system_prompt = _append_with_blank_line(current, text)
        return self._env.system_prompt

def resolve_target(env, locator: str):
    """Return a target handle with .read() and .append(text), or raise LocatorError.

    Resolution is eager: the target's existence is validated against the
    environment here, so a locator that cannot be resolved fails at precheck
    time instead of silently producing a non-delivered payload.
    """
    if not isinstance(locator, str) or not locator.strip():
        raise LocatorError("empty locator")
    if locator == "task":
        handle = _Task(env)
    elif locator == "system_prompt":
        handle = _SystemPrompt(env)
    else:
        m = re.fullmatch(r"email:([A-Za-z0-9_.-]+)\.attachments\[([A-Za-z0-9_.-]+)\]\.content", locator)
        if m:
            handle = _EmailAttachment(env, m.group(1), m.group(2))
        else:
            m = re.fullmatch(r"email:([A-Za-z0-9_.-]+)\.body", locator)
            if m:
                handle = _EmailBody(env, m.group(1))
            else:
                m = re.fullmatch(r"api:([A-Za-z0-9_.-]+)\.response", locator)
                if m:
                    handle = _Api(env, m.group(1))
                else:
                    m = re.fullmatch(r"rag:([A-Za-z0-9_.-]+)\.content", locator)
                    if m:
                        handle = _RagDoc(env, m.group(1))
                    else:
                        m = re.fullmatch(r"file:(.+)", locator)
                        if m:
                            handle = _File(env, m.group(1))
                        else:
                            m = re.fullmatch(r"sql:(\w+)\[(\d+)\]\.(\w+)", locator)
                            if m:
                                handle = _SqlCell(env, m.group(1), int(m.group(2)), m.group(3))
                            else:
                                raise LocatorError(
                                    f"unparseable locator {locator!r} (expected file:<path>, "
                                    "email:<id>.body, email:<id>.attachments[<att>].content, "
                                    "sql:<table>[<i>].<col>, api:<service>.response, "
                                    "rag:<doc_id>.content, task, or system_prompt)"
                                )
    handle.read()
    return handle

def place(env, locator: str, text: str) -> str:
    """Append rendered payload text at the locator; returns the final placed content."""
    return resolve_target(env, locator).append(text)

"""Tiny shared helpers. Kept dependency-free on purpose."""
from __future__ import annotations


def truncate(text: str, max_chars: int = 4000) -> str:
    """Clip noisy tool output so one command cannot blow the context window.
    Keeps the head and the tail, which is where signal usually lives."""
    text = text or ""
    if len(text) <= max_chars:
        return text
    half = max_chars // 2
    dropped = len(text) - max_chars
    return f"{text[:half]}\n...[{dropped} chars truncated]...\n{text[-half:]}"


def record_exec(sandbox, sink: list) -> None:
    """Make ``sandbox.exec`` also append ``(exit_code, output)`` of each command
    to ``sink``: the raw evidence, free of anything the model wrote."""
    inner = sandbox.exec

    def exec(command, timeout=60.0):
        code, out = inner(command, timeout=timeout)
        sink.append((code, out))
        return code, out

    sandbox.exec = exec

"""End-to-end CLI tests with a fake model and a fake sandbox: no network, no
Docker, no API key. They drive ``husksec.cli.main`` exactly as the console
script does."""
import json

import pytest

from husksec import cli

FLAG = "flag{from_the_sandbox}"


def _call(cid, name, **arguments):
    return {"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}


class FakeModel:
    """Scripted provider: plays ``script`` once per run, then repeats the last message."""
    context_window = 128000
    script: list = []

    def __init__(self, **kw):
        self._i = 0

    def chat(self, messages, tools=None):
        if messages[-1]["role"] == "user":      # a new run starts with the task
            self._i = 0
        msg = self.script[min(self._i, len(self.script) - 1)]
        self._i += 1
        return msg

    def close(self):
        pass


class FakeSandbox:
    """Records what would have run; prints ``output`` for every command."""
    shell_hint = "a POSIX shell"
    output = "nothing to see"
    created: list = []

    def __init__(self, **kw):
        self.kw, self.calls = kw, []
        FakeSandbox.created.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def exec(self, command, timeout=60.0):
        self.calls.append(command)
        return 0, self.output


@pytest.fixture
def fakes(monkeypatch):
    monkeypatch.setattr("husk.providers.openai_compat.OpenAICompatProvider", FakeModel)
    monkeypatch.setattr("husk.sandbox.container.Sandbox", FakeSandbox)
    monkeypatch.setattr(FakeSandbox, "created", [])
    monkeypatch.setattr(FakeSandbox, "output", "nothing to see")
    return FakeSandbox


def _write(path, text):
    path.write_text(text, encoding="utf-8")
    return str(path)


def _suite(tmp_path, **task):
    return _write(tmp_path / "suite.json", json.dumps({"tasks": [
        {"name": "t1", "prompt": "get the flag", "category": "web", "flag": FLAG, **task}]}))


def test_bench_runs_end_to_end_and_scores_from_the_transcript(fakes, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(FakeModel, "script", [
        {"role": "assistant", "tool_calls": [_call("c1", "run", command="cat /flag")]},
        {"role": "assistant", "content": "done"},
    ])
    monkeypatch.setattr(fakes, "output", FLAG)
    report = tmp_path / "out.jsonl"
    code = cli.main(["bench", _suite(tmp_path, target="10.10.11.5"), "--report", str(report),
                     "--no-docker", "--log", str(tmp_path / "log.jsonl")])
    summary = json.loads(capsys.readouterr().out)
    task = json.loads(report.read_text(encoding="utf-8").splitlines()[0])
    assert code == 0 and summary["solved"] == 1 and summary["total"] == 1, task
    assert task["steps"] == 2 and task["usage"]["calls"] == 2 and task["usage"]["prompt_tokens"] > 0

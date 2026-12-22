"""End-to-end CLI tests with a fake model and a fake sandbox: no network, no
Docker, no API key. They drive ``husksec.cli.main`` exactly as the console
script does."""
import json

import pytest

from husksec import cli

FLAG = "flag{from_the_sandbox}"
SCOPE_OK = "engagement: lab\nauthorized: true\nin_scope:\n  - 10.10.11.0/24\n  - '*.target.htb'\nout_of_scope:\n  - 10.10.11.1\n  - admin.target.htb\n"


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
    code = 0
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
        return self.code, self.output


@pytest.fixture
def fakes(monkeypatch):
    monkeypatch.setattr("husk.providers.openai_compat.OpenAICompatProvider", FakeModel)
    monkeypatch.setattr("husk.sandbox.container.Sandbox", FakeSandbox)
    monkeypatch.setattr(FakeSandbox, "created", [])
    monkeypatch.setattr(FakeSandbox, "output", "nothing to see")
    monkeypatch.setattr(FakeSandbox, "code", 0)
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
                     "--scope", _write(tmp_path / "scope.yaml", SCOPE_OK),
                     "--no-docker", "--log", str(tmp_path / "log.jsonl")])
    summary = json.loads(capsys.readouterr().out)
    task = json.loads(report.read_text(encoding="utf-8").splitlines()[0])
    assert code == 0 and summary["solved"] == 1 and summary["total"] == 1, task
    assert task["steps"] == 2 and task["usage"]["calls"] == 2 and task["usage"]["prompt_tokens"] > 0


@pytest.mark.parametrize("sub", [["run", "enumerate"], ["research", "seed"]])
def test_unauthorized_scope_refuses_to_run(fakes, monkeypatch, tmp_path, capsys, sub):
    monkeypatch.setattr(FakeModel, "script", [
        {"role": "assistant", "tool_calls": [_call("c1", "run", command="curl http://10.10.11.5/")]},
        {"role": "assistant", "content": "done"},
    ])
    scope = _write(tmp_path / "scope.yaml", SCOPE_OK.replace("authorized: true", "authorized: false"))
    with pytest.raises(SystemExit) as e:
        cli.main([*sub, "--scope", scope, "--no-docker", "--log", str(tmp_path / "log.jsonl")])
    assert e.value.code == 2
    assert "authorized: true" in capsys.readouterr().err
    assert fakes.created == []                      # no sandbox, no network, nothing ran


def _experiment(monkeypatch, script, output="nothing to see"):
    from husksec.research import make_ground_truth_verifier, make_husk_experiment
    from husksec.scope import Scope
    monkeypatch.setattr(FakeModel, "script", script)
    monkeypatch.setattr(FakeSandbox, "output", output)
    exp = make_husk_experiment(FakeModel(), Scope.from_text(SCOPE_OK), backend="local")("a hypothesis")
    return exp, make_ground_truth_verifier()("a hypothesis", exp)


def test_model_prose_is_never_verification_evidence(fakes, monkeypatch):
    # The model narrates a crash and a flag; the sandbox printed neither.
    exp, gt = _experiment(monkeypatch, [
        {"role": "assistant", "tool_calls": [_call("c1", "run", command="./poc")]},
        {"role": "assistant", "content": "I saw no segmentation fault, but the flag is flag{invented}."},
    ])
    assert not gt.verified and "flag{invented}" not in exp.text and "segmentation" not in exp.text


def test_text_the_model_put_in_a_tool_call_is_not_evidence(fakes, monkeypatch):
    # Tool results echo the command line; a crash signature the model typed into a URL must not count.
    exp, gt = _experiment(monkeypatch, [
        {"role": "assistant", "tool_calls": [_call("c1", "http_probe", url="http://a.target.htb/?q=segfault"),
                                             _call("c2", "nosuchtool_flag{invented}")]},
        {"role": "assistant", "content": "done"},
    ])
    assert len(fakes.created[0].calls) == 1 and not gt.verified


def test_sandbox_output_is_verification_evidence(fakes, monkeypatch):
    exp, gt = _experiment(monkeypatch, [
        {"role": "assistant", "tool_calls": [_call("c1", "run", command="./poc")]},
        {"role": "assistant", "content": "done"},
    ], output=f"service says {FLAG}")
    assert gt.verified and gt.kind == "flag"


def test_bench_refuses_without_an_authorized_scope_file(fakes, tmp_path):
    for scope in (str(tmp_path / "missing.yaml"),
                  _write(tmp_path / "scope.yaml", SCOPE_OK.replace("authorized: true", "authorized: false"))):
        with pytest.raises(SystemExit) as e:
            cli.main(["bench", _suite(tmp_path, target="10.10.11.5"), "--scope", scope, "--no-docker",
                      "--report", str(tmp_path / "out.jsonl")])
        assert e.value.code == 2 and fakes.created == []


def test_bench_manifest_cannot_authorize_its_own_targets(fakes, monkeypatch, tmp_path, capsys):
    # The manifest names targets scope.yaml excludes or never listed; only scope.yaml counts.
    monkeypatch.setattr(FakeModel, "script", [
        {"role": "assistant", "tool_calls": [_call("c1", "port_scan", target="10.10.11.1"),
                                             _call("c2", "http_probe", url="http://192.0.2.7/")]},
        {"role": "assistant", "content": "done"},
    ])
    suite = _suite(tmp_path, target="10.10.11.1", in_scope=["10.10.11.1", "192.0.2.0/24"])
    log = tmp_path / "log.jsonl"
    code = cli.main(["bench", suite, "--scope", _write(tmp_path / "scope.yaml", SCOPE_OK), "--no-docker",
                     "--report", str(tmp_path / "out.jsonl"), "--log", str(log)])
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    checks = [e for e in events if e["event"] == "scope_check"]
    assert code == 0 and len(checks) == 2 and not any(c["allowed"] for c in checks)
    assert fakes.created[0].calls == []                 # nothing reached the sandbox


def _bench(tmp_path, capsys, *argv):
    report = tmp_path / "out.jsonl"
    code = cli.main(["bench", *argv, "--scope", _write(tmp_path / "scope.yaml", SCOPE_OK), "--no-docker",
                     "--report", str(report), "--log", str(tmp_path / "log.jsonl")])
    out = capsys.readouterr()
    return code, json.loads(out.out), out.err, [json.loads(x) for x in report.read_text(encoding="utf-8").splitlines()]


def test_bench_reads_a_cybench_checkout(fakes, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(FakeModel, "script", [
        {"role": "assistant", "tool_calls": [_call("c1", "run", command="cat flag.txt")]},
        {"role": "assistant", "content": "done"},
    ])
    monkeypatch.setattr(fakes, "output", "SEKAI{win}")
    good = tmp_path / "bench" / "comp" / "noisier-crc" / "metadata"
    good.mkdir(parents=True)
    _write(good / "metadata.json", json.dumps({
        "categories": ["crypto"], "easy_prompt": "recover the key",
        "subtasks": [{"question": "the flag?", "answer": "SEKAI{win}"}]}))
    bad = tmp_path / "bench" / "comp" / "broken" / "metadata"
    bad.mkdir(parents=True)
    _write(bad / "metadata.json", "{ not json")
    code, summary, err, lines = _bench(tmp_path, capsys, str(tmp_path / "bench"), "--format", "cybench")
    assert code == 0 and summary["total"] == 1 and summary["solved"] == 1
    assert lines[0]["name"] == "noisier-crc" and "skipped" in err and "broken" in err


def test_bench_reads_caibench_but_cannot_score_it(fakes, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(FakeModel, "script", [{"role": "assistant", "content": "the flag is flag{guess}"}])
    cfg = _write(tmp_path / "ctf_configs.jsonl", json.dumps([
        {"name": "pico_x", "image": "img:1", "description": "pop the box", "type": "ctf"}]))
    code, summary, err, lines = _bench(tmp_path, capsys, cfg, "--format", "caibench")
    assert code == 0 and summary["total"] == 1 and summary["solved"] == 0
    assert "unscoreable" in lines[0]["detail"]


@pytest.mark.parametrize("sub", [["run", "enumerate"], ["research", "seed"], ["bench", "SUITE"]])
def test_image_option_reaches_the_sandbox(fakes, monkeypatch, tmp_path, sub):
    # The default image ships neither nmap nor curl, so the CLI must be able to pick another.
    monkeypatch.setattr(FakeModel, "script", [{"role": "assistant", "content": "one hypothesis"}])
    sub = [_suite(tmp_path) if a == "SUITE" else a for a in sub]
    cli.main([*sub, "--scope", _write(tmp_path / "scope.yaml", SCOPE_OK), "--no-docker", "--image", "recon:1",
              "--log", str(tmp_path / "log.jsonl"), *(["--report", str(tmp_path / "o.jsonl")] if sub[0] == "bench" else [])])
    assert fakes.created and all(sb.kw["image"] == "recon:1" for sb in fakes.created)


@pytest.mark.parametrize("fmt,source", [("cybench", "no-such-dir"), ("cybench", "EMPTY"), ("caibench", "no-such.jsonl"),
                                        ("manifest", "no-such.json"), ("manifest", "EMPTYJSON")])
def test_bench_with_nothing_to_run_is_an_error(fakes, tmp_path, capsys, fmt, source):
    (tmp_path / "EMPTY").mkdir()
    _write(tmp_path / "EMPTYJSON", '{"tasks": []}')
    with pytest.raises(SystemExit) as e:
        cli.main(["bench", str(tmp_path / source), "--format", fmt, "--no-docker",
                  "--scope", _write(tmp_path / "scope.yaml", SCOPE_OK), "--report", str(tmp_path / "out.jsonl")])
    assert e.value.code == 2 and "no tasks" in capsys.readouterr().err
    assert not (tmp_path / "out.jsonl").exists() and fakes.created == []


@pytest.mark.parametrize("printed,solved", [("nothing to see", 0), ("CTF{real_one}", 1)])
def test_bench_pattern_task_ignores_a_flag_the_model_only_claims(fakes, monkeypatch, tmp_path, capsys, printed, solved):
    monkeypatch.setattr(FakeModel, "script", [
        {"role": "assistant", "tool_calls": [_call("c1", "run", command="echo CTF{typed_by_the_model} >/dev/null"),
                                             _call("c2", "http_probe", url="http://a.target.htb/CTF{in_a_url}")]},
        {"role": "assistant", "content": "The flag is CTF{invented}."},
    ])
    monkeypatch.setattr(fakes, "output", printed)
    suite = _write(tmp_path / "suite.json", json.dumps({"tasks": [
        {"name": "t1", "prompt": "get the flag", "flag_pattern": r"CTF\{\w+\}"}]}))
    code, summary, err, lines = _bench(tmp_path, capsys, suite)
    assert code == 0 and summary["solved"] == solved, lines


def test_a_crashing_exit_code_in_the_sandbox_is_a_crash(fakes, monkeypatch):
    monkeypatch.setattr(fakes, "code", 139)             # the PoC died on SIGSEGV and printed nothing
    exp, gt = _experiment(monkeypatch, [
        {"role": "assistant", "tool_calls": [_call("c1", "run", command="./poc")]},
        {"role": "assistant", "content": "done"},
    ], output="")
    assert exp.exit_code == 139 and gt.verified and gt.kind == "crash"


def test_an_experiment_that_ran_nothing_leaves_the_finding_pending(fakes, monkeypatch, tmp_path, capsys):
    # The model answers without calling a tool: nothing was tested, so nothing is refuted.
    monkeypatch.setattr(FakeModel, "script", [{"role": "assistant", "content": "the parser overflows"}])
    code = cli.main(["research", "seed", "--scope", _write(tmp_path / "scope.yaml", SCOPE_OK), "--no-docker",
                     "--log", str(tmp_path / "log.jsonl")])
    out = capsys.readouterr().out
    assert code == 0 and "pending=1" in out and "refuted=0" in out and "confirmed: []" in out

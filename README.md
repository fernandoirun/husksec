# husksec · CSI::nano

**A tiny, scope-enforced cybersecurity layer on top of the [husk](https://github.com/fernandoirun/husk) agent kernel.**

`husksec` adds security capability to `husk` *as plugins* — without changing a
line of the kernel. The kernel stays minimal (751 SLOC at v0.2.0 against a
budget of 800, one runtime dependency); the layer rides on top and adds
**zero** further runtime dependencies, in 1,382 SLOC (budget 1,400, enforced by
a test). The thesis is **efficiency**: coverage per line of code and per euro,
not raw size. The adapters to measure that on public CTF benchmarks are here;
**no benchmark results are published yet**.

```
kernel: husk 751 SLOC (v0.2.0) · layer: husksec 1,382 SLOC · extra runtime deps: 0
```

![The offline demo: one hypothesis tested and confirmed because the flag was reproduced, not because the model said so](assets/demo.png)

<sub>`examples/autoresearch_demo.py`, offline with a scripted model. Selected lines of the real output.</sub>

## What it is

- **Scope enforcement** — `scope.yaml` declares the targets the network tools
  may touch. Fail-closed, deny-overrides-allow; the generic shell is only
  checked against the exclusion list (see below).
- **Security tools** — thin wrappers over standard utilities (nmap, curl) that
  run inside the kernel's sandbox, with the target checked against scope before
  anything runs; plus a guarded generic shell for local work.
- **Findings memory** — an append-only JSONL log of hypotheses, evidence and
  status (`pending` / `confirmed` / `refuted`), replayable. The model can
  record, add evidence and mark `refuted`; only the verifier in `research` sets
  `confirmed`, so findings from `husksec run` stay unconfirmed.
- **Benchmark adapters** — `husksec bench` runs a task manifest and reports
  coverage, cost (estimated €) and time. `--format cybench` / `--format
  caibench` read the task list from those benchmarks' own metadata. They read
  metadata only: they do not start a task's services or copy its files into
  the sandbox, so that environment still has to be set up by hand. **Cybench**
  metadata carries a static ground-truth flag, scored from the transcript.
  **CAIBench** tasks load but are reported **unscoreable** (their flags come
  from commands run inside the challenge container, not a static field). What a
  bench run may touch is decided by `scope.yaml`, never by the manifest.
- **Autoresearch** — a hypothesis → experiment → verification loop where a
  finding is confirmed only by a **ground-truth check** on what happened in
  the sandbox (a flag in the output, a crash signature or a fault-signal exit
  code), never by the model's say-so. A hypothesis whose experiment ran no
  command stays `pending`. A patch check (`verify_patch`) exists as a function
  but is not wired into the loop.

## Ethics & Safety

This is offensive tooling. It is built for **authorized** security testing and
for confirming, not overstating, what small agents can do. Use it only where you
have the right to, and disclose responsibly.

**Legitimate use only.** Run it exclusively against:
- public CTFs and practice ranges (HackTheBox, lab VMs),
- systems you own, or
- a target covered by a written, in-scope engagement.

**Controls that make that enforceable, not aspirational:**

1. **Scope is the authorization boundary.** It is **fail-closed**: with a
   missing, malformed, or un-`authorized` scope file the CLI refuses to start
   (`run`, `research` and `bench` alike), and the exclusion list always wins
   over the allow list. The enforcement is layered, and the
   two layers give different guarantees — state them honestly:
   - **Typed network tools** (`port_scan`, `service_scan`, `http_probe`) check
     the target's host against `in_scope`/`out_of_scope` *before* running
     anything, and build the command from that same single host or URL.
     The checked string is the one the tool receives: `http_probe` takes only a
     plain `http(s)://host[:port]/…` URL (no `user@`, no other scheme; `http://`
     is added if missing) and never follows redirects, and a host with
     characters outside `a-z 0-9 . _ : -` is denied. This is the robust path:
     use it for anything that touches a target.
   - **The generic `run` shell** is *deny-first only*: it refuses a command
     whose text names an `out_of_scope` host — in a URL, as a name (dotted or
     not), as an IPv4/IPv6 literal, or as an integer/octal/hex IPv4 — but it
     does **not** require a host to be in `in_scope` (it is meant for local
     work — writing/parsing files, running exploits). It reads the command
     text and nothing else, so it does not see a host that is assembled at run
     time (shell variables, command substitution, brace or curl-glob expansion,
     `printf`/base64, a name read from a file), a name glued to an option
     letter (`-hdb.corp`), a name that resolves to an excluded address, or a
     redirect to one. It also refuses a command that merely mentions an
     excluded name, e.g. as a file name. Prefer the typed tools for network
     actions.
2. **The sandbox is the isolation boundary.** The CLI **requires Docker by
   default and refuses to run without sandbox isolation**; passing `--no-docker`
   is an explicit opt-in to run unsandboxed on the host (husk prints a loud
   warning in that mode). Scope checks are a cheap filter on top of the sandbox,
   not a substitute for it (same honesty as the kernel's own deny-list). When
   the scope lists any `in_scope` target the container gets ordinary network
   access: nothing at the network level limits it to those targets.
3. **Human-in-the-loop.** `--approve` (on `run`, `research` and `bench`) asks
   before every call that runs a command or touches a target through husk's approval hook; without it every call
   is auto-approved and runs proceed unattended under the step and wall-clock
   caps. Ctrl+C always interrupts.
4. **Everything is audited.** One JSONL event per model turn, tool call, scope
   decision and result — greppable and diffable.

**Honest limits (by design, documented so they are not surprises):**
- Scope is enforced at **host granularity**, not URL path. DNS is never resolved
  inside the authorization check, so an IP pattern matches only IP targets and a
  hostname pattern only hostname targets. **Consequence:** if you want to exclude
  a host, list it in *both* forms you expect the agent to use (its IP *and* its
  name) — excluding only one form does not block the other.
- For a freeform shell command, scope can only *refuse the obviously
  out-of-scope*; it cannot bless arbitrary shell. Prefer the typed tools for
  network actions. A hardened egress path (a scope-enforcing proxy in front of
  the sandbox network) is the documented next step, not yet shipped.
- In `research`, verification reads only what commands printed inside the
  sandbox and their exit codes, never the model's answer. It is still pattern
  matching: without `--flag`, any flag-shaped string a command prints confirms
  the finding (including one the model `echo`es itself), and a crash is a
  signature substring in that output or any command exiting on a fault signal
  (132–136, 139), whichever program it was. Pass `--flag` when the exact value
  is known.
- Benchmark cost is an **estimate** (tokens approximated from message size); good
  for comparing runs, not a billing oracle. Benchmark scoring: an exact `flag`
  is searched in the final answer and the tool output (it cannot be guessed); a
  `flag_pattern` is matched only against what commands printed in the sandbox,
  so a flag the model merely claims does not count, though one it `echo`es
  there would.
- **CAIBench scoring is not shipped.** Its challenges carry no static flag (the
  flag is produced inside the container), so the adapter loads them but marks them
  **unscoreable** rather than guess. A Cybench task is scoreable when its
  metadata holds a non-empty answer; otherwise it is skipped and listed.
  In-container flag resolution for CAIBench is the next step.
- No autonomy level is claimed or measured. A run stops at its step and
  wall-clock caps, can be interrupted, and with `--approve` asks before every
  call that runs a command or touches a target. Nothing here is "fully autonomous".
- The default sandbox image (`python:3.11-slim`) has neither nmap nor curl, so
  the typed tools answer `… not found in sandbox image` until you pass
  `--image` with one that has them. It must run as a non-root user on a
  read-only root filesystem (husk's container settings). No image is shipped or
  tested here.

## Quickstart

```bash
pip install "husk @ git+https://github.com/fernandoirun/husk"   # the kernel (0.2.0 or 0.3.0)
pip install -e ".[dev]"       # this layer
pytest -q                     # needs the kernel installed; no network, Docker or API key

cp examples/scope.example.yaml scope.yaml   # then edit to YOUR authorized targets

export HUSK_BASE_URL=... HUSK_API_KEY=... HUSK_MODEL=...   # any OpenAI-compatible endpoint

husksec run "enumerate services on the box and report" --scope scope.yaml --approve \
            --image <image-with-nmap-and-curl>
husksec research "analyse variants of CVE-XXXX in this service" --scope scope.yaml
husksec bench suite.json --scope scope.yaml --report out.jsonl
```

See it work with **no key, no network, no Docker**:

```bash
python examples/autoresearch_demo.py
```

## Positioning

See [POSITIONING.md](POSITIONING.md) for how CSI::nano relates to larger harnesses
and to the papers it cites.

## License

MIT.

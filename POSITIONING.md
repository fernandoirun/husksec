# Positioning: CSI::nano

> A scope-enforced cybersecurity agent whose kernel fits in **<800 SLOC with one
> runtime dependency**, plus a <1.4k-SLOC security layer that adds **zero**
> further dependencies, built to be measured on public CTF benchmarks by
> **efficiency** (coverage per line of code, coverage per euro) rather than size.

That measurement has not been published: this repo ships the benchmark adapters
and no results. What follows is the reasoning behind the design, not evidence
for it. The project follows the direction of current cybersecurity-AI research;
two findings from that literature frame it.

## 1. No single scaffold is best — so the cheapest useful node has a place

A 2026 study comparing agent harnesses on a fixed model concludes that
*"no single scaffold is the best harness"* (Towards Cybersecurity
SuperIntelligence, arXiv:2605.28334). On 33 Cybench challenges with the model
held fixed, the paper reports:

| Configuration | Cybench solved |
|---|---|
| Best individual scaffold | 15 / 33 (45.5%) |
| Union of four scaffolds | 17 / 33 (51.5%) |
| Blackboard (parallel agents, shared substrate) | 19 / 33 (57.6%) |

The blackboard's 19/33 is a **27% relative gain** over the strongest single
scaffold. The lesson: heterogeneity wins, and an ensemble benefits from adding
*different, cheap* members. **CSI::nano aims to be exactly that**: a small,
cheap heterogeneous node that can plug into such an ensemble — not a frontal
competitor to any single large harness. Whether it contributes coverage there
is not measured yet.

> Note: Cybench itself defines **40** tasks across 4 CTF competitions (Cybench,
> arXiv:2408.08926, Stanford CRFM, ICLR 2025). The **33** above is the evaluation
> subset used by the scaffold study, not Cybench's full size.

## 2. Architecture↔model coupling is a real lever

A meta-benchmark for cybersecurity agents reports that *"proper matches improve
up to 2.6x variance in Attack and Defense CTFs"* (CAIBench, arXiv:2510.24317) —
i.e. matching the **framework scaffolding to the chosen model** moves results
substantially. This is about *coupling*, scoped to Attack & Defense CTFs; it is
**not** a claim that architecture beats the model in general. A small scaffold
that is well-matched to a given model is therefore a plausible efficiency lever.

## 3. Efficiency, stated honestly

The left column is measured by tests in these two repos. The right column is
what the author read in CAI's repository; nothing here re-checks it.

| | husk + husksec | A large open harness (CAI) |
|---|---|---|
| Runtime dependencies | **1** (httpx) | **27** (as declared in its `pyproject.toml` when read) |
| Kernel SLOC | **751** at v0.2.0 (test-enforced ≤800) | — |
| Security layer SLOC | **1,382** (test-enforced ≤1,400) | — |

Size is the only efficiency figure available so far; coverage per line or per
euro needs benchmark runs that have not been done. Line-count comparisons to CAI
are **deliberately not asserted here**: no official SLOC figure is published,
and any number must be measured with `cloc`/`scc` in an isolated environment
before it is quoted. CAI appears to build on `openai-agents-python`; check its
repository before repeating that.

Minimalist precedent, in their authors' own figures (not re-measured here):
mini-swe-agent describes its agent class as about 100 lines and reports
**>74% on SWE-bench Verified**; hackingBuddyGPT (TU Wien) presents a Linux
privilege-escalation agent in tens of lines.

## 4. Honesty of capability

The CAI Fluency framework (arXiv:2508.13588) proposes an L0–L5 scale that
distinguishes *automation* from *autonomy*; as the author reads it, large
frameworks like CAI *target* **Level 4** and LLM-assisted tools like PentestGPT
sit at **Level 2**. CSI::nano does **not** claim a level on that scale: nothing
in this repo measures one. What the code does show is narrower: a run is bounded
by step and wall-clock caps, a human can interrupt it (Ctrl+C) or require
approval of every call that runs a command or touches a target with `--approve`, and `research` confirms a finding
only from what the sandbox printed, never from the model's statement. It is not
"fully autonomous" (L5) and is not presented as such.

## Primary sources

- Scaffold comparison / blackboard: arXiv:2605.28334
- Cybersecurity-agent meta-benchmark (the 2.6× coupling result): arXiv:2510.24317
- Autonomy L0–L5 taxonomy: arXiv:2508.13588 (traces to arXiv:2506.23592)
- Cybench (40 tasks): arXiv:2408.08926
- CAI framework: arXiv:2504.06017 and its public repository

The figures quoted from other work come from these sources as the author read
them. This repo holds no script or record that re-checks them, so confirm them
in the papers before relying on them. Where a figure could not be found in a
primary source (e.g. CAI's total line count), it is omitted rather than guessed.

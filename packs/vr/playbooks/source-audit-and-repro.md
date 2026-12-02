---
name: source-audit-and-repro
description: High-signal source/library bug archetypes, non-vacuous sanitizer and benign-control checks, and parallel copy/attempt delegation patterns.
tags: [vr, source-audit, reproducer, sanitizers, delegation]
---

## High-signal bug archetypes (source & library audits)

When forming candidate claims on source trees and libraries, prioritize:

- **Promise-vs-enforcement gaps:** doc comments, config keys, or unused access-control parameters that are not enforced at runtime on the path to the sink.
- **Ineffective or unreachable guards:** checks placed after early returns, validator-vs-executor or cross-context quoting differentials, sibling-operator asymmetries, or process-global limits disabled elsewhere.
- **Library-consumer boundaries:** public APIs reachable by downstream embedders under documented defaults (not toy CLIs, and excluding caller violations of explicit unsafe preconditions).

## Reproducer & attribution discipline

- **Minimal harness:** smallest input and fewest moving parts with target in a known starting state; record versions, config, and starting state so the run is reproducible.
- **Separate state check:** confirm the effect by inspecting changed state rather than trusting only an exit code or return value.
- **Mechanism attribution:** verify the end state was reached by the claimed bug, not a side effect or unrelated failure.
- **Non-vacuous test and sanitizer runs:** confirm the runner actually executed your check (non-zero test count, expected control behavior, and `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`, `MSAN_OPTIONS=halt_on_error=1`, `ASAN_OPTIONS=detect_leaks=0`). Exit `0` from `0 tests run`, a skipped filter, or a non-halting warning proves nothing.
- **Matched-size benign control for memory/resource DoS:** run a benign input of identical byte size under identical memory caps and flags, capturing both handles. An OOM caused by a cap near baseline startup footprint, or without clear amplification over the benign control, is not a DoS primitive.

## Parallel delegation (`workspace: "copy"` & `attempt`)

- Keep each scout brief to one hypothesis, one input, and one decisive observation (`question`, `scope`, `not yours`, `return`, `stop`). Use `agent_fanout` for independent branches and `agent_spawn` for sequential work.
- Track in-flight hypotheses as open `claim` records rather than `coverage_record` with `outcome: "needs_follow_up"` (open `needs_follow_up` entries block `finish` until resolved).
- When parallel scouts edit overlapping files, launch with `workspace: "copy"` and merge winning edits via `agent_adopt` (`preview: true` to inspect first).
- When multiple plausible exploit paths share an objective pass/fail check command, use `attempt` (`mode: "fresh"`, distinct `approaches`, and a `check` command that exits `0` only on primitive observation). Adopt the winning copy with `agent_adopt` and re-run the check in your own workspace for `execution` evidence (check output inside a copy selects the attempt and cannot be cited as `evidence`).
- A scout's prose is unverified data; re-run decisive checks yourself or reproduce independently before promoting a claim. Disagreement between two scouts is the next experiment.

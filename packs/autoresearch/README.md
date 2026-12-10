# `autoresearch` Pack

Built-in pack implementing a **Phase-0 Bootstrap → 4-Island Autoresearch** topology inspired by [Claudini (`arXiv:2603.24511`)](https://arxiv.org/abs/2603.24511) and adapted for Ferret's prefix-cached local inference and tamper-evident execution contracts.

## How It Works

1. **Phase 0 (`bootstrap` role + `BootstrapGate`):**
   - One session inspects the workspace, prepares the build/reproduction environment, ensures a working baseline (`v0`) exists, defines **4 distinct island priors**, and calls `autoresearch_init`.
   - `autoresearch_init` freezes a clean workspace snapshot inside `~/.ferret/missions/<id>/autoresearch-seed`, compiles `mutable_globs` vs. `frozen_globs`, runs `eval_train_cmd` in a clean copy, and seals `v0` in the mission journal.
2. **Phase 1 (Rust-Orchestrated 4-Island Loop via `autoresearch_run`):**
   - No LLM middle-manager sits in the loop. `autoresearch_run` schedules 4 concurrent researcher islands (`island-0`..`island-3`) across bounded episodes in isolated `Workspace::Copy` directories (forking directly from Phase 0's cached prefix when running on the same model profile).
   - **Warm-up Diversity Gate:** During the first epoch (`epoch_len = 3`), cross-island checkout is blocked so each island establishes an independent structural basin.
   - **Clean-Room Scoring (`eval_submit`):** Official evaluations run in a fresh clone of the frozen seed overlaid *only* with `mutable_globs` files, serialized per mission so benchmarks never contend on GPUs/CPUs.
   - **Mechanical `ESCAPE` & `RECOMBINE`:** After `patience` non-improving episodes on an island, the Rust scheduler switches the island to `ESCAPE` (restoring the island's best variant and requiring `structural_change: true`) and alternates with `RECOMBINE` (fusing strong variants across islands).
3. **Phase 2 (Held-Out Generalization, Adoption & Adversarial `verifier`):**
   - Record-breaking and top variants are checked against `eval_holdout_cmd` (when configured), the winning variant is adopted cleanly into the workspace, and the read-only `verifier` audits the benchmark and diff for reward-hacking before `finish` succeeds.

## Usage

```bash
ferret run --pack autoresearch -w /path/to/workspace "Minimize token-forcing loss on the benchmark under 1e15 FLOPs"
```

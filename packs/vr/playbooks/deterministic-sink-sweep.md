---
name: deterministic-sink-sweep
description: Eliminate completion bias on large codebases with a deterministic AST/ripgrep sink sweep before manual deep-dive.
tags: [vr, coverage, source-audit, sink-sweep, anti-completion-bias]
---

## When to use

Use this playbook at the start of any multi-file source or library audit to prevent completion bias — stopping after the first interesting file or missing unvisited sinks in large repositories.

## Workflow

1. **Inventory the full in-scope tree first.**
   - Use `glob` or a single `bash` command to count files by extension/directory and identify every external entrypoint (HTTP/RPC handlers, CLI parsers, FFI exports, public library APIs, deserializers, background workers).
   - Exclude generated, vendored, or test-only trees only after confirming they are not shipped or reachable at runtime.

2. **Run a deterministic first-pass sink sweep.**
   - Execute a narrow, reproducible ripgrep/AST/tree-sitter sweep via `bash` across the entire in-scope tree (saving a compact JSON/TSV surface manifest in scratch or feeding structured items into `security_ingest`). Cover language-appropriate high-risk classes:
     - **Command / process exec:** `exec`, `spawn`, `system`, `popen`, `Command::new`, shell `-c`, template/eval execution.
     - **Deserialization & dynamic loading:** `pickle`, `yaml.load`, `unserialize`, `ObjectInputStream`, `dlopen`, dynamic imports, reflection.
     - **Query & injection sinks:** formatted/concatenated SQL, LDAP, XPath, NoSQL, or regex/ReDoS on untrusted input.
     - **Filesystem & archive handling:** path joins on user input, `tar`/`zip` extraction without canonical-root checks, symlink/TOCTOU writes, `chmod`/`chown`.
     - **Memory & FFI boundaries:** `unsafe`, raw pointer arithmetic, `memcpy`/`strcpy`/`sprintf`, unchecked allocation length multiplication, integer truncation before bounds checks.
     - **Auth, crypto & config enforcement:** routes lacking auth/authz middleware, promise-vs-enforcement config flags, weak/static keys, unverified signatures, timing/comparison bugs.

3. **Register the full surface manifest before deep-diving.**
   - Ingest discovered endpoints, modules, and sink clusters via `security_ingest` or `security_record` so mission coverage reflects the actual attack surface rather than only the files read so far.
   - Check `security_query` (`coverage` and `dead_ends`) so you do not duplicate already-disposed surfaces.

4. **Triage by reachability, not file order.**
   - Rank sink clusters by: (a) external/untrusted reachability, (b) missing or asymmetric guards (sibling handlers where one enforces auth/sanitization and another omits it), and (c) blast radius.
   - Dispatch narrow, one-hypothesis experiments per high-value cluster rather than wandering file by file.

5. **Close the coverage loop before finishing.**
   - Compare audited files and `security_query` dispositions against your initial manifest.
   - For every audited sink that turns out safe, record a grounded `ruled_out` disposition citing the exact file, line, and enforcing check — never leave high-risk surface clusters silently unexamined.

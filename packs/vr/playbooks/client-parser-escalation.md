---
name: client-parser-escalation
description: Escalate external URL/media/document fetches into parser/codec CVE reachability, heap corruption, or SSRF/RCE.
tags: [vr, escalation, parser, codec, ssrf, memory-corruption]
---

## When to use

Use this playbook when an authorized target fetches attacker-controlled URLs, images, PDFs, Office documents, archives, fonts, or audio/video streams — including observations initially triaged as a "low" IP/User-Agent leak or unauthenticated outbound request.

## Escalation workflow

1. **Fingerprint the fetcher and downstream parser stack.**
   - Inspect binaries, shared libraries, manifests, and lockfiles (`dep_scan`, `bin_survey`, `read`, `grep`, `bash` with `ldd`/`readelf`/`strings`) to identify the exact HTTP client and media/document libraries (e.g., ImageMagick, libwebp, libpng, Poppler, Ghostscript, FFmpeg, libxml2, Pillow, PDFBox) and their compile-time codecs/delegates.
   - Capture the outbound fetch headers (`User-Agent`, `Accept`, redirect behavior, TLS/DNS path) via `oast_mint`/`oast_poll` or local harness so you know what parser receives the response bytes.

2. **Check CVE/advisory reachability before assuming impact.**
   - Query `cve_lookup` and `advisory_lookup` for the exact library versions.
   - A manifest version match is only a candidate: trace the call graph (`grep`, `bin_xrefs`, `bin_decompile`) from the network/file ingest entrypoint to the vulnerable parser function, checking whether the codec is enabled, whether size/pixel/page caps reject the trigger, and whether a sandbox/seccomp/separate process isolates the parser.

3. **Test protocol, redirect, and parser-dispatch boundaries.**
   - **Redirect & scheme handling:** Check whether `301`/`302`/`307` redirects reach loopback, link-local, metadata endpoints, or non-HTTP schemes (`file://`, `gopher://`, `dict://`, `ftp://`).
   - **MIME vs magic-byte sniffing:** Serve mismatched `Content-Type` headers (e.g., `image/png` with SVG, PDF, PostScript, or ZIP/DOCX magic bytes) to see whether the backend dispatches on magic bytes into a richer parser (SVG delegates, Ghostscript, XML external entities).
   - **Nested containers & metadata:** Test EXIF/ICC/XMP chunks, embedded fonts, SVG `<image href=...>` / `<use>`, PDF streams/actions, and ZIP/TAR entry path traversal or decompression bombs.

4. **Prove execution-grade impact with a matched benign control.**
   - Build the smallest local or `box_exec` reproducer demonstrating the concrete primitive (crash/ASAN/heap corruption via `gdb_probe`, arbitrary file read, internal SSRF response disclosure, or code execution).
   - **Benign control (mandatory):** Run a matched-size valid benign file of the same media/document type through the exact same fetch-and-parse path under identical caps/timeouts. For memory-DoS or crash claims, show the benign control succeeds cleanly while the malformed input triggers the fault.

5. **Disposition & anti-slop gate.**
   - Open a linked escalation `claim` (`branches_from`) for each concrete bridge link and back it with `execution` `evidence`.
   - If the parser is patched, sandboxed, or strictly validates formats and only a benign outbound IP/User-Agent fetch remains, record the tested bridge dead ends in `note` (`kind: "dead_end"`) and **suppress the unescalated P3** — never file an unescalated IP leak or unverified version string as a `fn-*` finding.

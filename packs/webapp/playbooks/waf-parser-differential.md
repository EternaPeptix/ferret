---
name: waf-parser-differential
description: Probe WAF/validator vs backend parser differentials (content-type, encoding, JSON/Unicode, HPP, path normalization) before ruling out blocked sinks.
tags: [webapp, escalation, waf, parser-differential, bypass]
---

## When to use

Use this playbook when an active probe triggers a `403`, `406`, `429`, or synthetic block page on a route with plausible backend sink reachability. A first WAF block proves a filter saw one encoding — not that the backend is safe.

## Step 1: Confirm edge/WAF vs application validation

- Send a minimal benign control to the exact same URL, method, and auth profile (`http_send`), then compare against the blocked request via `traffic_diff`.
- Distinguish edge/WAF blocks (distinct `Server`, `CF-RAY`, `X-Amz-Cf-Id`, `Akamai`, generic HTML/JSON block body, fast edge latency) from backend schema/type validation (application error schema, field-level validation message).

## Step 2: Test parser-differential axes minimally

Respect scope rate limits; test one axis per request so `traffic_diff` stays unambiguous:

1. **Content-Type & body parser switching.**
   - Test whether the backend accepts alternate serializations the WAF inspects differently: `application/x-www-form-urlencoded` <-> `application/json` <-> `multipart/form-data` <-> `text/plain` <-> `application/xml`.
   - Test Content-Type parameter/charset variants (e.g., `application/json; charset=utf-8`, `charset=utf-16`, extra whitespace/casing, or `multipart` boundary quirks).

2. **Encoding & serialization differentials.**
   - **JSON Unicode escapes:** `\u003c`, `\u0027`, `\u002f` inside JSON strings or keys (decoded by JSON parsers, often missed by regex WAF rules).
   - **Double / partial URL encoding:** `%252e%252e%252f`, mixed encoded/unencoded delimiters, or non-standard percent/UTF-8 normalization.
   - **Syntax-level equivalents:** Alternate SQL/HTML/JS/shell tokens (inline comments `/**/`, whitespace variants `%09`/`%0a`/`%0c`, alternate event handlers or numeric expressions). Use `codec_calc` for deterministic encoding checks.

3. **HTTP Parameter Pollution (HPP) & duplicate keys.**
   - Supply duplicate query/form parameters (`?id=safe&id=<payload>`) or duplicate JSON object keys (`{"role":"user","role":"admin"}`). Gateways frequently validate the first key while backends use the last key or join values.

4. **Path, method, and framing normalization.**
   - Path parameter segments (`/api/v1;x=1/admin`), dot-segment variants (`/%2e/`, `/..;/`), double slashes, or trailing-dot/casing mismatches between reverse proxy routing and backend router.
   - Method override headers (`X-HTTP-Method-Override`, `X-Method-Override`, `_method`) when the WAF ruleset keys on HTTP verb.
   - Oversized benign prefix fields (within authorized payload caps) when an edge WAF only inspects the first N KiB of a request body.

## Step 3: Verification & anti-slop gate

- **A `200 OK` bypass alone is not a finding.** Prove the underlying backend sink/impact (SQLi, SSRF, XSS, authz bypass, path traversal) with execution-grade `evidence`, captured `ex-*` exchanges, and a matched benign control showing the differential behavior.
- If the backend normalizes safely or rejects every differential variant consistently, record the tested axes in a `dead_end` `note` and `coverage_record` (`ruled_out`) citing the exact blocking/validating evidence rather than looping on brute-force payloads.

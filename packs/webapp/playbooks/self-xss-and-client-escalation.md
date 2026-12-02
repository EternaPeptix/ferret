---
name: self-xss-and-client-escalation
description: Escalate Self-XSS and client-side primitives into cross-principal account takeover via auth/state chaining, or suppress if unescalated.
tags: [webapp, escalation, xss, client-side, csrf, oauth]
---

## When to use

Use this playbook whenever you observe JavaScript execution, HTML/DOM injection, or client-side storage manipulation that initially fires only in the attacker's own session (Self-XSS) or requires unlikely self-interaction.

## Escalation chains to test

Open a linked `claim` (`branches_from`) for each plausible bridge rather than filing or immediately discarding the primitive:

1. **Login-CSRF + Self-XSS (principal swap).**
   - Test whether the login flow accepts cross-site `POST` (or `GET`) without a valid per-session anti-CSRF token or `SameSite=Strict` cookie gating.
   - If an attacker can silently log a victim's browser into the attacker's account where the Self-XSS payload executes, verify whether the execution can survive or pivot back to the victim's identity (e.g., via an open `window.opener`/iframe to an authenticated endpoint, cookie tossing, service worker registration, or credential/autofill capture).

2. **Cookie tossing & sibling-subdomain pivot.**
   - Check whether the Self-XSS origin shares a registrable parent domain with a higher-value app (`sub.target.tld` -> `app.target.tld`).
   - Test writing a path-scoped cookie (`document.cookie = "session=...; domain=.target.tld; path=/target"`) without `__Host-` prefix protection to fixate a session, override a double-submit CSRF token, or poison a state cookie read by the main app.

3. **OAuth / SSO / account-linking hijack.**
   - Inspect OAuth/OIDC authorization callbacks and "connect external account" endpoints (`traffic_query`, `http_send`) for missing/unvalidated `state`, loose `redirect_uri` prefix/open-redirect checks, or CSRF on account linking.
   - Check whether forcing a victim to link or authenticate into an attacker-controlled profile delivers the stored Self-XSS payload into the victim's active session.

4. **`postMessage`, storage, and client gadget chains.**
   - Search frontend bundles (`grep`, `read`) for `addEventListener("message", ...)` handlers with missing or substring `event.origin` checks, `window.name` sinks, `location.hash`/query DOM sinks, or unauthenticated cross-origin cache/storage reads that convert a self-only write into a victim-triggered execution.

## Proof requirements & anti-slop gate

- **Cross-principal execution proof:** Show with captured `ex-*` exchanges (`traffic_query` / `traffic_diff`) and two distinct principals (`user_a` victim, `user_b` attacker) that the chain actually crosses the principal boundary and yields real impact (session/token theft, unauthorized state change, or persistent victim code execution).
- **Benign control:** Include a normal non-malicious control request/flow demonstrating the boundary holds without the exploit chain.
- **Refuse unescalated P3:** If login has working CSRF + `SameSite` defense, cookies are `__Host-`-scoped, OAuth `state` is strictly bound, and no client gadget bridges principals, record the tested chains as `dead_end` `note` entries and **do not record unescalated Self-XSS as a `fn-*` finding**.

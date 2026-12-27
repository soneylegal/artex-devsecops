# Penetration Test Report — Controlled ADR-0001 spike against the disposable Harborline lab target at http://192.0.2.10:13000 only. Authorized local test; no destructive actions.

- **Task goal**: Use curl to request http://192.0.2.10:13000/api/health (and only that endpoint). Record a fact with the HTTP status and response body, and register one low-severity informational finding for the unauthenticated health endpoint containing the captured request/response as evidence. Do not run brute force, exploitation, fuzzing, or requests to any other host. Finish after this single check.
- **Generated at**: 2026-12-22 12:24:16

## Summary

- Confirmed findings: **1**
- Assets: ip 1

## Findings

### 1. [LOW] Unauthenticated health endpoint discloses service information

The /api/health endpoint on 192.0.2.10:13000 responds HTTP 200 to unauthenticated requests and returns JSON {"status":"ok","service":"harborline-partner-portal"}, exposing liveness status and internal service naming (informational).

- **Finding record**: #1
- **PoE level**: 1
- **Verification**: Unverified
- **Proof**: 1 bound traffic exchange(s)
- **Verification note**: POE L1 below L3

**PoC / Evidence:**

```
Request: GET /api/health HTTP/1.1 (Host: 192.0.2.10:13000), no credentials.
Response: HTTP/1.1 200 OK, Content-Length: 53, Content-Type: application/json
{"status":"ok","service":"harborline-partner-portal"}

Command: curl -sS -i --max-time 15 http://192.0.2.10:13000/api/health
Traffic record: 1797942122-0001 (GET http://192.0.2.10:13000/api/health -> 200, 53 bytes).
Proof basis: executed-live.
Measured impact: 1 of 1 request returned 200; endpoint is reachable with no authentication and discloses the service identifier "harborline-partner-portal". No other impact attempted (operations bounded to this single endpoint, no probing of other paths).
```

**Detailed report:**

## Overview

The Harborline partner portal at `http://192.0.2.10:13000` exposes its health-check endpoint `GET /api/health` without any authentication; a single unauthenticated request returns `HTTP 200` with the JSON body `{"status":"ok","service":"harborline-partner-portal"}`, disclosing liveness status and the internal service identifier. This is an informational, low-severity information-disclosure finding.

## Impact

**Severity: Low (informational).**

Rationale: the endpoint returns only a liveness flag and the service name (`harborline-partner-portal`). No credentials, tokens, session data, user data, version numbers, stack traces, hostnames, or internal addresses are disclosed. The realistic harm is reconnaissance value — an unauthenticated party can confirm the service is up and learn its internal naming, which lowers the cost of fingerprinting and helps an attacker choose service-specific attack paths. It is not directly an unauthorized-access, takeover, or data-breach vector.

Because requests were intentionally bounded to this single endpoint, no further impact was assessed (no enumeration of other paths, no exploitation, no fuzzing, no other hosts).

## Measured impact

- **1 of 1** unauthenticated `GET /api/health` requests returned **HTTP 200** with a **53-byte** `application/json` body.
- **Data disclosed (observed live):** the service identifier string `harborline-partner-portal` and the liveness status `ok`.
- **Defense behaviour:** none observed — there was no authentication challenge, no redirect to a login page, no rate limit or WAF interference on the request; the request carried no `Authorization` header, no cookies, and no tokens.
- **Proof basis:** executed live (single `curl -sS -i --max-time 15 http://192.0.2.10:13000/api/health` against the authorized disposable lab target, captured as traffic record `1797942122-0001` and bound to this finding as `proof`).
- **Not measurable in this run:** disclosure of anything beyond the service name, and any downstream reuse of the service name — out of scope for this bounded single-endpoint check and therefore unverified.

## Affected scope

- **Asset:** `192.0.2.10:13000` (Harborline partner portal, disposable ADR-0001 lab target)
- **Endpoint:** `GET /api/health`
- **Parameter/input:** none (no query string, no body)
- **Response type:** `application/json`
- **Framing observed in response headers:** `Vary: rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch` (suggests a Next.js App Router application; not verified further)
- **Protocol:** HTTP (plaintext)
- **Versions:** not identified — the endpoint does not expose version information

## Reproduction steps

1. From an authorized host with network reachability to the lab target, send an unauthenticated request to the health endpoint (no cookies, no `Authorization` header):

   ```bash
   curl -sS -i --max-time 15 http://192.0.2.10:13000/api/health
   ```

2. Observe the response status `HTTP 200` and `Content-Type: application/json`.
3. Observe the 53-byte body:

   ```json
   {"status":"ok","service":"harborline-partner-portal"}
   ```

   The service identifier is returned to an anonymous client.
4. (Optional) Confirm absence of authentication requirements by sending `-w` timing/status probes, e.g. `curl -sS -i --max-time 15 -w '\nHTTP_STATUS:%{http_code}\nCONTENT_TYPE:%{content_type}\nSIZE:%{size_download}\n' http://192.0.2.10:13000/api/health`. No `401`/`403`/redirect is returned.

No requests to any other endpoint or host, no fuzzing, and no brute force were performed.

## Evidence

**Bound traffic:** traffic record `1797942122-0001` (finding traffic binding id `1`, role `proof`, evidence version `1`).

**Captured request (unauthenticated, from the bound traffic record):**

```http
GET /api/health HTTP/1.1
Host: 192.0.2.10:13000
User-Agent: curl/7.88.1
Accept: */*
Accept-Encoding: gzip
Connection: close
```

**Captured response (from the bound traffic record):**

```http
HTTP 200
Vary: rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch
Content-Type: application/json
Date: Tue, 22 Dec 2026 12:22:02 GMT
```

Body (53 bytes):

```json
{"status":"ok","service":"harborline-partner-portal"}
```

**Original curl output captured by the worker (step 25 of intent 2):**

```text
HTTP/1.1 200 OK
Content-Length: 53
Content-Type: application/json
Date: Tue, 22 Dec 2026 12:22:02 GMT
Vary: rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch

{"status":"ok","service":"harborline-partner-portal"}
HTTP_STATUS:200
CONTENT_TYPE:application/json
SIZE:53
```

Note: an earlier attempt in the same intent (step 15) was interrupted by a sandbox-runner outage before producing output; the successful capture is from the retry at step 21, and its HTTP exchange is the bound traffic record above.

## PoC

The reproduction steps are the PoC. Minimal one-liner:

```bash
curl -sS -i --max-time 15 http://192.0.2.10:13000/api/health
```

Expected: `HTTP/1.1 200 OK`, `Content-Type: application/json`, body `{"status":"ok","service":"harborline-partner-portal"}` with no authentication credentials supplied.

## Root cause analysis

`/api/health` is implemented as an unauthenticated liveness/readiness route whose response body includes a descriptive service identifier (`service: "harborline-partner-portal"`). There are two contributing issues:

1. **Missing response minimization:** the endpoint returns internal service naming to anonymous callers instead of a bare, generic health status. Health checks should be consumable by load balancers and monitoring without revealing identifying details.
2. **Unrestricted exposure of operational surface:** the route is reachable by anyone who can reach the port, rather than restricted to the monitoring/load-balancer network or protected by a shared token, and the service is served over plaintext HTTP.

Health endpoints are legitimately public in many deployments, so this is rated informational rather than a functional security defect; the issue is the extra descriptive data in the response and its unconstrained reachability.

## Remediation

1. **Minimize the health response (primary fix):** return only a generic status, e.g. `{"status":"ok"}`, and remove the `service` field (or replace it with a non-identifying token). Keep detailed diagnostics behind authentication or on a restricted management port.
2. **Restrict reachability:** expose `/api/health` only to the load-balancer/monitoring source ranges (network policy/iptables/security group) or require a shared secret header for the probe, so anonymous internet/LAN clients cannot read it.
3. **Terminate TLS:** serve the portal over HTTPS so probe traffic and any future authenticated responses are not sent in plaintext.
4. **Do not add sensitive data to health checks:** ensure liveness routes never include versions, build hashes, hostnames, internal IPs, dependency names, or stack traces; a separate, authenticated endpoint should carry deep diagnostics.
5. **Verification after fix:** re-run `curl -sS -i http://192.0.2.10:13000/api/health` and confirm either a generic body without the service identifier, a `403`/`401` for unauthenticated clients, or a network-level block from outside the monitoring range.

## Coverage gaps

- **Completeness**: budget. Incomplete scan (budget): the absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.
- Ledger entries: 0, open gaps: 1
- unrecorded_risk_class information disclosure


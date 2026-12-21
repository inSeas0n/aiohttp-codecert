# Security & Coordinated Disclosure Policy

`AiohttpCodeCert` is a defensive-only formal verification campaign targeting **already-patched** historical pure-Python advisories (`H01`–`H12`) in pinned `aio-libs/aiohttp` tag **`v3.14.5`** (`f17c631bddcfd4ec712342db28f1d3381a3fec71`, `Apache-2.0`).

## Scope & Defensive Posture

- All verification, parity checking, and `TemporaryDirectory()` CVE-reintroduction runs execute strictly offline (`0` live network probes, `0` weaponized DoS payloads, `0` external exploit delivery).
- The offline `v3.14.5` audit (`scripts/audit_live_aiohttp.py`, recorded in `artifacts/live_audit_report.json`) honors upstream `THREAT_MODEL.md` (separating `User:` application responsibilities from library maintainer scope) and upstream `SECURITY_EXTRA.md` reporting guidance.
- Result on pinned `v3.14.5`: **`CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`auto_embargo_latched = false`, `0` unpatched core defects discovered across the 13 audited pure-Python target modules).

## Reporting Upstream `aio-libs/aiohttp` Vulnerabilities

If you discover an unpatched security vulnerability in `aio-libs/aiohttp`, do **not** open a public issue or pull request. Follow the upstream `aio-libs/.github/SECURITY.md` process:

1. Review upstream `THREAT_MODEL.md` (`https://github.com/aio-libs/aiohttp/blob/v3.14.5/THREAT_MODEL.md`) and `SECURITY_EXTRA.md` (`https://github.com/aio-libs/aiohttp/blob/master/SECURITY_EXTRA.md`) to confirm the issue is in maintainer scope.
2. Open the **Security** tab on `aio-libs/aiohttp` and click **Report a vulnerability**:
   - **Primary channel:** `https://github.com/aio-libs/aiohttp/security/advisories/new`
3. **Fallback email channel (if you do not have a GitHub account):**
   - `security@aio-libs.org`

## Reporting Issues in `AiohttpCodeCert`

To report a soundness bug, TCB gap, or verification-harness flaw in `AiohttpCodeCert` itself, contact **Jordan D. Endres** (`jdendres93@gmail.com`). Any newly discovered unpatched upstream defect triggers an automatic local embargo (`auto_embargo_latched = true`, `0` public export rows) until upstream coordinated disclosure concludes.

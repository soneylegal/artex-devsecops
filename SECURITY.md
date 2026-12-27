# Security Policy

## Authorized use only

ARTEX DevSecOps is intended for authorized security testing, defensive validation,
and controlled research. Do not use it against systems you do not own or for which
you do not have explicit written authorization. Keep signed scope, target gates,
and human approvals enabled; never expose the control plane or local lab target to
the public internet without a trusted TLS reverse proxy and appropriate access
controls.

## Reporting a vulnerability

Do not open a public issue containing exploit details, credentials, tokens, customer
data, or reproduction steps against a live third-party system.

Report suspected vulnerabilities privately through this repository's GitHub Security
Advisories ("Report a vulnerability" on the Security tab) or by contacting the
maintainer through GitHub. Include, when possible:

- affected version or commit;
- component and concise impact;
- minimal reproduction steps in an isolated environment;
- suggested remediation, if known.

Reports are reviewed on a best-effort basis. Please allow time for triage and a fix
before public disclosure, and avoid accessing, modifying, or exfiltrating data that
does not belong to you.

## Scope and safe research

- Do not test targets outside an explicitly authorized engagement scope.
- Do not include real secrets, API keys, session cookies, or personal data in issues,
  pull requests, logs, screenshots, or test fixtures.
- If a secret is accidentally exposed, revoke/rotate it immediately and notify the
  maintainer through a private channel.

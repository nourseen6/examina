| ID | Finding | CWE | Found by | CVSS v3.1 | Severity in our context | Fix | Verified by |
|---|---|---|---|---|---|---|---|
| R1 | Demo password hard-coded in source | CWE-798 | Bandit B105 | **4.8 Medium**<br>`AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N` | Low | seed.demo_password: from EXAMINA_DEMO_PASSWORD or generated per install into instance/demo-password.txt (0600); tests use a random password per run | TL6_35 |
| R2 | Unbounded integer in URL overflows SQLite and returns 500 | CWE-190 | Fuzzer | **5.3 Medium**<br>`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` | Medium | BoundedIntConverter caps URL integers at 2^31-1 (404 beyond) | TL4_03 + fuzzer |
| R3 | Missing security headers (HSTS CSP X-Frame-Options nosniff Referrer-Policy Permissions-Policy) | CWE-693 | Header check | **4.3 Medium**<br>`AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` | Medium | web_security.add_headers: CSP self-only without inline, X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy, COOP/CORP; HSTS on the real domain | TL8_10, TL8_11 + ZAP |
| R4 | Server banner discloses Werkzeug and Python versions | CWE-200 | Header check | **5.3 Medium**<br>`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | Low | run.py QuietRequestHandler: Server header is 'eXamina' only | TL8_13 + ZAP |
| R5 | No CSRF token on state-changing forms (SameSite=Lax only) | CWE-352 | Manual review | **5.3 Medium**<br>`AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N` | Medium | web_security: HMAC CSRF token bound to a __Host- cookie and the session, on every POST form and the JSON API | TL8_05 to TL8_09 + ZAP |
| R6 | Dependencies not pinned and not hash-verified | CWE-1104 | Manual review | **7.5 High**<br>`AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | Low | requirements.in -> requirements.txt via pip-compile --generate-hashes; install with --require-hashes; tamper test in 03_Security/evidence/R6-hash-tamper-test.txt | TL5_03 + tamper test |
| R7 | Known vulnerabilities in pip used to build the environment | CWE-1395 | pip-audit | **7.0 High**<br>`AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H` | Low | pip upgraded 25.3 -> 26.3.1 and pinned with hashes in requirements-dev.txt; pip-audit of the environment: no known vulnerabilities | pip-audit (0) |
| R8 | Fonts and photos loaded from third-party sites | CWE-829 | Manual review | **4.2 Medium**<br>`AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N` | Low | Fonts (OFL) and campus photos served from /static; CSP font-src/img-src 'self' | TL8_12 |
| R9 | Cross-Origin-Embedder-Policy header missing | CWE-693 | OWASP ZAP baseline (after scan) | **3.1 Low**<br>`AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | Low | web_security.HEADERS: Cross-Origin-Embedder-Policy: require-corp (every resource is same-origin) | TL8_10 + ZAP |
| R10 | Possible hardcoded password: 'demo-password.txt' | CWE-259 | Bandit B105 (after scan) | n/a (false positive) | Low | No fix needed: the string is the name of the file that holds the generated password. Marked # nosec B105 with the reason. | TL5_01 |

Why each CVSS vector was chosen:

- **R1**: Anyone who reads the source can sign in as a demo student; staff still need 2FA.
- **R2**: Any visitor triggers an unhandled exception (500); the generic error page leaks nothing.
- **R3**: Without CSP / X-Frame-Options the pages can be framed (clickjacking) and XSS has no second wall.
- **R4**: The exact server and Python versions are shown to everyone.
- **R5**: A forged POST from another site; SameSite=Lax already blocks most cases, hence AC:H.
- **R6**: A substituted package at install time runs code; needs a compromised index or mirror.
- **R7**: Known pip issues when installing a malicious package; local developer tool.
- **R8**: A third party sees every visit and could change the CSS if compromised.
- **R9**: Missing cross-origin isolation; only matters together with a side-channel bug.

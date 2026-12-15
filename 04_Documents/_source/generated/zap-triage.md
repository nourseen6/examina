| ZAP rule | Alert | Before (risk, instances) | After | Our verdict | Why |
|---|---|---|---|---|---|
| 10015 | Re-examine Cache-control Directives | Info (5) | Info (5) | False positive | We send no-store on signed-in pages; ZAP only asks to re-examine it |
| 10020 | Missing Anti-clickjacking Header | Medium (5) | - | Real, fixed (R3) | X-Frame-Options DENY + frame-ancestors 'none' |
| 10021 | X-Content-Type-Options Header Missing | Low (5) | - | Real, fixed (R3) | X-Content-Type-Options: nosniff |
| 10027 | Information Disclosure - Suspicious Comments | Info (1) | Info (1) | False positive | An ordinary code comment in examina.js |
| 10031 | User Controllable HTML Element Attribute (Potential XSS) | Info (4) | Info (6) | False positive | The reflected value is HTML-escaped by Jinja (TL8_03) |
| 10035 | Strict-Transport-Security Header Not Set | Low (5) | Low (5) | By design | HSTS is sent on the real domain only; on self-signed localhost it locks the browser out (TL8_10b) |
| 10036 | Server Leaks Version Information via "Server" HTTP Response Header Field | Low (5) | - | Real, fixed (R4) | Server header is now 'eXamina' |
| 10038 | Content Security Policy (CSP) Header Not Set | Medium (5) | - | Real, fixed (R3) | Strict CSP, no inline code |
| 10049 | Non-Storable Content | Info (4) | Info (5) | Informational | A consequence of no-store, which we want |
| 10063 | Permissions Policy Header Not Set | Low (5) | - | Real, fixed (R3) | Permissions-Policy |
| 10111 | Authentication Request Identified | Info (1) | Info (1) | Informational | ZAP noticed a sign-in form |
| 10202 | Absence of Anti-CSRF Tokens | Medium (5) | - | Real, fixed (R5) | CSRF token in every POST form |
| 90004 | Cross-origin isolation headers missing (COOP, CORP, COEP) | Low (15) | - | Real, fixed (R3 and R9) | One rule for three headers: COOP and CORP added in Step 5 (R3), COEP added after the first after-scan pass (R9) |

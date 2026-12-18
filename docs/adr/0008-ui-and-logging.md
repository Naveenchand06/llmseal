# 0008: Static UI shell, token-protected API, no raw text anywhere

**Decision.** `/ui` is one embedded HTML file without any data, served without a token. All data comes from `GET /api/*`, which needs the admin token as a bearer header. There is no cookie, so there is no CSRF. The page keeps the token in `sessionStorage`. The CSP allows only the embedded script and style, by hash.

Findings have no field for the matched text. Previews show a public prefix (`AKIA`), the last digits of a card or phone number, or only the length. Injection previews name the signals. Error messages follow the same rule.

`/metrics` is open by default because the default listener is loopback only. `server.metrics_auth` adds the token, and llmseal warns when it is off on other interfaces.

Counters live in 24 hourly buckets and findings in a ring buffer, so memory is fixed.

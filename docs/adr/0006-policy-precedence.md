# 0006: Most specific policy rule wins, fail closed

**Decision.** An exact type (`secret.jwt`) beats a category (`secret`), which beats `default`. The order in the file does not matter. The strictest action of all findings decides about the request.

- Unknown settings, unknown rule names and missing actions are startup errors. A typo must not silently disable a rule.
- If a scanner fails, the request is not forwarded.
- `allow` ignores a finding completely, `log` records it.
- Blocks return HTTP 403 with code `request_blocked` or `response_blocked`. OpenAI SDKs do not retry 403.

Defaults: secrets are blocked on input and redacted on output, PII is redacted both ways, injection and deny rules block, and a canary in the output blocks.

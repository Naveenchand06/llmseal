# Security policy

## Reporting a vulnerability

Please use **Report a vulnerability** on the Security tab of the GitHub repository. Do not open a public issue. Include a minimal example, with fake data, and the output of `llmseal version`.

In scope, for example: a bypass of authentication or limits, raw secrets or prompts in logs, errors, metrics or the UI, a provider key reaching a client or a wrong host, a crash or excessive CPU use caused by one request, and secrets that get through a stream although the same text is caught without streaming.

A prompt injection that the heuristics miss is a known limitation, not a vulnerability. A pull request that adds it to `testdata/redteam/` is welcome.

## Supported versions

Only the latest release.

## Running llmseal safely

- llmseal speaks plain HTTP. Keep it on loopback, or put a TLS proxy in front.
- Set `server.metrics_auth: true` when others can reach the port.
- Pass provider keys as environment variables from a secret store. `llmseal.yaml` holds only hashes, but also your canaries, so keep it private.
- Give every application its own tenant and key. To rotate, add the new hash, restart, switch the application, then remove the old hash.
- Treat llmseal as one layer. Give LLM applications least privilege, and do not rely on the gateway to stop every injection.

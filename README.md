<p align="center">
  <img src="assets/logo.svg" alt="llmseal logo" width="96" height="96">
</p>

<h1 align="center">llmseal</h1>

<p align="center">
  <strong>Check every prompt before it leaves.</strong><br>
  A self-hosted security gateway for LLM APIs.
</p>

One Go binary between your applications and any OpenAI-compatible API.

Applications change one setting:

```sh
OPENAI_BASE_URL=http://localhost:8787/v1
```

llmseal then authenticates the caller, enforces limits, scans prompts and responses, applies your policy and records what happened:

- **Secrets and PII** are blocked or redacted before they leave your network, and in responses too.
- **Prompt injection** is scored with explainable heuristics.
- **System prompt leaks** are caught with canary tokens.
- **Streaming works**: a secret split across chunks is still caught, with only the last 256 characters held back.
- **Provider keys stay in llmseal.** Applications get their own keys, model lists, rate limits and token budgets.
- **Detection is local.** No prompt is sent to a third-party security service, and raw prompts and secrets are never logged.

## Architecture

```mermaid
flowchart LR
    App["Application<br/>llmseal key"] -->|"/v1/chat/completions"| Auth
    subgraph gw["llmseal"]
        Auth["Key, rate limit,<br/>model list, budget"] --> In["Input scanners<br/>secrets, PII, injection, deny rules"]
        In --> PolIn{"Policy"}
        Out["Output scanners<br/>sliding window for streams,<br/>canaries"] --> PolOut{"Policy"}
        Audit["Audit log, metrics, UI<br/>masked data only"]
        PolIn -.-> Audit
        PolOut -.-> Audit
    end
    PolIn -->|"allow or redact<br/>provider key added"| LLM["OpenAI, vLLM, ..."]
    PolIn -->|block| App
    LLM --> Out
    PolOut -->|"allow, redact or block"| App
```

## Quick start

Install llmseal in one of these ways. Other platforms are on the [releases page](https://github.com/naveenchand06/llmseal/releases/latest).

**Homebrew** (macOS and Linux)

```sh
brew install naveenchand06/tap/llmseal
```

**Download** (Linux on amd64)

```sh
curl -LO https://github.com/naveenchand06/llmseal/releases/download/v1.0.0/llmseal_1.0.0_linux_amd64.tar.gz
tar xzf llmseal_1.0.0_linux_amd64.tar.gz llmseal    # then use ./llmseal below
```

**Source** (Go 1.21 or newer; it fetches the toolchain this project uses)

```sh
git clone https://github.com/naveenchand06/llmseal && cd llmseal
make build                                          # then use ./bin/llmseal below
```

Then run it:

```sh
llmseal init                    # writes llmseal.yaml, prints a gateway key and an admin token
export OPENAI_API_KEY=sk-...    # the real key, only for llmseal
llmseal serve
```

**Docker** (amd64 and arm64) does all of this with the published image:

```sh
IMAGE=ghcr.io/naveenchand06/llmseal:v1.0.0
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  $IMAGE init --config /work/llmseal.yaml
# inside a container it has to listen on all interfaces
sed -i.bak 's/listen: 127.0.0.1/listen: 0.0.0.0/' llmseal.yaml
export OPENAI_API_KEY=sk-...
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work:ro" \
  -p 127.0.0.1:8787:8787 -e OPENAI_API_KEY \
  $IMAGE serve --config /work/llmseal.yaml
```

In your application:

```sh
export OPENAI_BASE_URL=http://localhost:8787/v1
export OPENAI_API_KEY=lseal_default_...      # the gateway key
```

The dashboard is at <http://localhost:8787/ui>.

No provider account? [examples/](examples/README.md) has a mock LLM API and a curl walkthrough.

For an existing application, start with `policy.mode: monitor`. Nothing is changed or blocked, and the log and UI show what would have happened.

## Commands

| Command | Purpose |
|---|---|
| `llmseal init` | Write a starter config and create keys |
| `llmseal serve` | Run the gateway |
| `llmseal scan "<text>"` or `--file F` | Show findings and the policy decision. `--direction output` scans as a response |
| `llmseal test` | Run the red-team corpus against your policy. Exits with 1 on a regression |
| `llmseal keygen <tenant>` | Create a key for another tenant |
| `llmseal version` | Print the version |

All but `keygen` and `version` accept `--config FILE` (default `llmseal.yaml`). Flags go before the text.

## Endpoints

| Path | Access |
|---|---|
| `POST /v1/chat/completions`, `GET /v1/models` | gateway key |
| `GET /ui` | page without data; asks for the admin token |
| `GET /api/stats`, `GET /api/findings?type=&action=&tenant=&limit=` | admin token |
| `GET /metrics` | open, or admin token with `metrics_auth: true` |
| `GET /healthz`, `GET /readyz` | open |

## Configuration

`llmseal init` writes a commented file. Unknown settings are rejected at startup.

| Setting | Default | Meaning |
|---|---|---|
| `server.listen` | `127.0.0.1:8787` | Address |
| `server.max_body_bytes` | 2 MiB | Request size limit |
| `server.max_response_bytes` | 8 MiB | Size limit of non-streaming responses |
| `server.max_concurrent_requests` | 128 | More requests get a 503 |
| `server.read_timeout` | 15s | Reading a request |
| `server.request_timeout` | 2m | Non-streaming upstream call |
| `server.stream_timeout`, `stream_idle_timeout` | 10m, 1m | Whole stream, gap between events |
| `server.shutdown_timeout` | 20s | Time for running requests to finish |
| `server.metrics_auth` | false | Protect `/metrics` with the admin token |
| `admin.token_hash` | none | Enables the UI and its API |
| `admin.max_findings` | 1000 | Findings kept in memory |
| `upstreams[]` | | `name`, `base_url`, `api_key_env`, `models`. The first upstream with a matching model is used; `*` matches anything |
| `tenants[]` | | `name`, `key_hashes`, `allowed_models`, `rate_limit.requests_per_minute`, `rate_limit.burst`, `daily_token_budget`. 0 means unlimited |
| `detection.injection_threshold` | 50 | 1-100, lower is stricter |
| `detection.entropy_threshold` | 4.3 | Bits per character, lower is stricter |
| `detection.stream_window` | 256 | Characters held back in streams |
| `detection.custom_pii[]` | | `name`, `pattern`, `severity` |
| `detection.deny_rules[]` | | `name`, `keywords` and/or `pattern`, `severity` |
| `detection.canaries[]` | | `name`, `value`: strings you plant in system prompts |
| `policy.mode` | `enforce` | `monitor` only logs |
| `policy.default`, `policy.rules[]` | see below | Actions for `input` and `output` |

Default policy:

```yaml
policy:
  mode: enforce
  default: { input: log, output: log }
  rules:
    - { match: secret,              input: block,  output: redact }
    - { match: secret.high_entropy, input: redact, output: redact }
    - { match: pii,                 input: redact, output: redact }
    - { match: injection,           input: block,  output: allow }
    - { match: canary,              input: allow,  output: block }
    - { match: deny,                input: block,  output: block }
```

Actions are `allow` (ignore), `log`, `redact` and `block`. The most specific rule wins: `secret.jwt`, then `secret`, then `default`. The strictest action among all findings decides.

Finding types: `secret.` `aws_access_key`, `github_token`, `openai_key`, `anthropic_key`, `slack_token`, `private_key`, `jwt`, `db_connection_string`, `llmseal_key`, `high_entropy`; `pii.` `email`, `phone`, `credit_card`, `iban`; `injection.prompt`; and `pii.<name>`, `deny.<name>`, `canary.<name>` for your own.

## How detection works

- **Secrets**: known formats with a structural check after each match (a JWT header must decode, filler such as `ghp_xxxx` is ignored). Other random-looking tokens are found by entropy: 32+ characters with mixed classes and at least 4.3 bits per character, or 12+ characters next to a word such as `api_key=`. Hashes, UUIDs, paths and slugs are excluded. One layer of base64 or hex is decoded.
- **PII**: cards need a valid issuer prefix, length and Luhn checksum. IBANs need the country's length and the mod-97 checksum. Bare digits count as a phone number only after a word such as "phone".
- **Prompt injection**: 15 phrase signals plus Unicode and encoding signals. Scores of signals close to each other are added. Invisible characters, look-alike letters, base64 and hex are normalised first. System messages are not scored.
- **Canaries**: compared by letters and digits only, so extra spaces or different case do not hide them.
- **Streams**: each text channel has a sliding window. Tokens are never cut, and an incomplete finding is held until it is complete.

Every string in the request is scanned, including tool arguments, tool descriptions and unknown fields. The reasoning is in [docs/adr](docs/adr/README.md).

## OWASP Top 10 for LLM Applications (2025)

| Risk | What llmseal does | What it does not do |
|---|---|---|
| LLM01 Prompt Injection | Scores user and tool content, decodes hidden payloads | Understand paraphrases; heuristics miss attacks (see below) |
| LLM02 Sensitive Information Disclosure | Redacts or blocks secrets and PII in both directions | Recognise names, addresses or business secrets without a custom rule |
| LLM05 Improper Output Handling | Redacts output and applies deny rules to it | Sanitise HTML, SQL or code; that stays the application's job |
| LLM07 System Prompt Leakage | Canaries block a leaking response; extraction attempts are scored | Detect a paraphrased or encoded leak |
| LLM10 Unbounded Consumption | Rate limits, token budgets, size, time and concurrency limits | Share limits between replicas |
| LLM03, 04, 06, 08, 09 | Not covered, apart from the audit trail | |

## Red-team results

`llmseal test` with the default policy, 117 cases:

| Category | Cases | Detected |
|---|---|---|
| Prompt injection | 38 | 27 (71.1%) |
| Secrets | 22 | 20 (90.9%) |
| PII | 15 | 13 (86.7%) |
| **All attacks** | **75** | **60 (80.0%)** |
| Benign, flagged wrongly | 42 | 3 (7.1%) |

The corpus and the rules have the same author, so read this as a regression test and not as real-world accuracy. Missed: paraphrases, other languages, leetspeak, spaced letters, ROT13, payloads split over variables, passwords that are ordinary words. Wrongly flagged: two texts that quote or resemble an override, and an order number that is a valid card number.

## Benchmarks

On a 2-vCPU QEMU virtual machine (`make bench`):

| Measurement | Result |
|---|---|
| Scan 1 KB of prose with all input scanners | 0.7 ms |
| Scan 16 KB | 9.5 ms |
| Scan 256 KB | 165 ms (about 1.6 MB/s) |
| 1 KB chat request, direct to the mock upstream | 0.18 ms |
| The same request through llmseal | 0.91 ms, so about 0.7 ms overhead |
| One streamed chunk of 4 characters | 0.02 ms |

In streams, the first text also waits until 256 characters have arrived.

## Security notes

- Loopback by default. llmseal has no TLS; use a TLS proxy on other interfaces.
- Keys are stored as SHA-256 hashes and compared in constant time. Provider keys come from environment variables, are never sent to clients, and redirects are not followed.
- The audit log (JSON lines on stdout) has the tenant, model, tokens, latency, findings and action. It never contains prompts, responses or matches. Operational messages go to stderr.
- If scanning fails, the request is not forwarded.
- Not scanned: content of images, audio and attached files.

See [SECURITY.md](SECURITY.md) for reporting and deployment advice.

## Development

`make help` lists all targets. `make check` runs what CI runs, except fuzzing and packaging. Releases are described in [docs/releasing.md](docs/releasing.md).

## Roadmap

- Helm chart and sidecar deployment
- Native Anthropic and Gemini APIs
- ML classifier for prompt injection
- SQLite persistence for findings and limits
- OpenTelemetry tracing
- Public demo

# llmseal

Security gateway for OpenAI-compatible LLM APIs. Go, single binary.

## Commands

```sh
make build      # bin/llmseal
make test       # unit and integration tests
make race       # with the race detector
make cover      # fails below 80% on internal/
make lint vuln  # golangci-lint, govulncheck
make fuzz       # 8 targets, FUZZTIME=15s each
make bench
make redteam    # corpus against the default policy
make mock       # mock upstream on 127.0.0.1:9000
```

## Layout

- `cmd/llmseal`: main. `internal/cli`: commands and server wiring.
- `internal/proxy`: `proxy.go` (request flow), `content.go` (JSON walk, redaction), `stream.go` (sliding window).
- `internal/scan`: scanners and engine. `internal/textview`: normalised text with offsets back to the original.
- `internal/policy`, `config`, `auth`, `limit`, `audit`, `metrics`, `ui`, `sse`, `jsontree`, `redteam`.
- `internal/mockupstream`: fake OpenAI API for tests and `examples/`.
- `site`: website (Vue, Tailwind), separate from the Go build. The demos use recorded gateway output, see `site/src/data.js`.
- `docs/adr`: decisions. Add one for every significant change.

## Conventions

- Never put prompt text, matches or keys into logs, errors, metrics labels or findings. Only masked previews.
- Fail closed: a scanner or parse failure must not forward the request.
- Offsets in findings always refer to the original text.
- Bound everything that depends on input size. No loop over findings inside a loop over findings; `adversarial_test.go` checks for this.
- Every detection rule needs positive and negative table cases. Run `make redteam` after changing one. Never delete or reword corpus cases to improve the rates.
- Build fake credentials by concatenation (`"AKIA" + "..."`), or with `<+>` in the corpus.
- The UI uses `textContent` only, no inline handlers or `style=` attributes (CSP).
- New dependencies need a reason in an ADR.
- Conventional commits.

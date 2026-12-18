# 0001: Go, two direct dependencies, stdlib CLI

**Context.** A security gateway sits on the most sensitive path of an application. Every dependency is attack surface.

**Decision.** Go, with two direct dependencies:

- `go.yaml.in/yaml/v3`: YAML parsing. The standard library has none. This is the fork maintained by the YAML organisation; `gopkg.in/yaml.v3` is no longer maintained.
- `github.com/prometheus/client_golang`: the official metrics client. Histograms and the text format are easy to get subtly wrong.

The CLI uses the standard `flag` package. Six commands with a handful of flags do not justify cobra. Rate limiting, SSE parsing and key handling are small enough to own and test.

`llmseal keygen` is an addition to the original command list. Keys are stored hashed, so without it users would have to hash keys by hand to add a tenant.

**Consequences.** Flags must come before the text: `llmseal scan --direction output "text"`.

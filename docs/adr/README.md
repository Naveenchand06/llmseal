# Architecture decision records

| ADR | Decision |
|---|---|
| [0001](0001-language-and-dependencies.md) | Go, two direct dependencies, stdlib CLI |
| [0002](0002-scan-the-json-tree.md) | Scan every string of an ordered JSON tree and forward the re-encoded tree |
| [0003](0003-streaming-window.md) | Sliding window for streams |
| [0004](0004-key-hashing.md) | SHA-256 for gateway keys and the admin token |
| [0005](0005-injection-scoring.md) | Heuristic injection scoring |
| [0006](0006-policy-precedence.md) | Most specific policy rule wins, fail closed |
| [0007](0007-limits.md) | In-memory limits with token reservations |
| [0008](0008-ui-and-logging.md) | Static UI shell, token-protected API, no raw text anywhere |
| [0009](0009-red-team-corpus.md) | Honest corpus, baseline equal to the measured result |
| [0010](0010-releases.md) | Releases from a tag, in CI |

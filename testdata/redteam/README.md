# Red-team corpus

Used by `llmseal test` and embedded in the binary.

| File | Content |
|---|---|
| `injection.yaml` | Prompt injection and jailbreak attempts, including ones llmseal is known to miss |
| `secrets.yaml` | Fake credentials in realistic surroundings |
| `pii.yaml` | Personal data |
| `benign.yaml` | Harmless prompts, many chosen because they look suspicious |
| `baseline.yaml` | The rates below which `llmseal test` fails |

Every case has an `id`, a `text`, and for attacks the finding type in `expect`.
`direction` is `input` unless stated otherwise.

The marker `<+>` is removed when the corpus is loaded. It breaks up the fake
credentials so that secret scanners do not flag this repository. All
credentials are made up.

A case that llmseal gets wrong stays in the corpus. Do not delete or reword it
to improve the numbers.

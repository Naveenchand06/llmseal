# 0005: Heuristic injection scoring

**Context.** Prompt injection has no format that can be validated. A single regex is either too broad or too narrow.

**Decision.** Each signal has a weight. Distinct signals within 1200 bytes are added up, capped at 100, and compared with a threshold (default 50). Repeating a signal does not add to the score, and weak signals far apart in a long document do not either.

Text is normalised first (invisible characters removed, homoglyphs and full-width letters folded). Base64 and hex are decoded up to two layers.

System and developer messages are not scored: they are written by the application and legitimately contain phrases such as "you are now".

**Consequences.** Every decision can be explained by naming the signals. Paraphrases and other languages are missed; see the red-team results. An ML classifier is on the roadmap.

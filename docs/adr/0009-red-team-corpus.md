# 0009: Honest corpus, baseline equal to the measured result

**Decision.** The corpus was written before the first measurement and includes attacks that heuristics cannot catch and benign prompts that look like attacks. The first run gave 80.0% detection and 11.9% false positives. Two signatures were then tightened because they were too loose in general, which gave 7.1%. The remaining errors are documented, not tuned away.

`baseline.yaml` equals the measured result, so any change that makes it worse fails `llmseal test` and CI.

Fake credentials are split with `<+>` in the corpus and built by concatenation in Go tests, so GitHub push protection does not reject the repository.

**Consequences.** The rates describe this corpus. They are not an estimate of real-world performance: the same author wrote the rules and the cases.

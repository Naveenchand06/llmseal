# 0010: Releases from a tag, in CI

**Context.** Users put this binary in front of their provider keys, so they need to know where it came from. Releases built on a laptop cannot show that.

**Decision.** Pushing a version tag runs the CI checks and then goreleaser in GitHub Actions. Only the publishing job has write permissions. It uses no build cache, all actions are pinned to a commit, and archives and images get signed provenance.

The release is not a draft. goreleaser updates the Homebrew cask in either case, and the cask would point to files that cannot be downloaded yet. Pre-release tags are the way to try a release: they leave Homebrew and `latest` alone.

The cask goes to the existing `homebrew-tap`. The workflow token cannot write to another repository, so a token limited to that repository is needed.

**Consequences.** Whoever can push a tag can publish. Protect `v*` tags with a repository ruleset.

# Releasing

Pushing a version tag publishes a release. `.github/workflows/release.yml` first runs all CI checks, then publishes:

- archives for Linux, macOS and Windows, with checksums, on GitHub
- `ghcr.io/naveenchand06/llmseal` for amd64 and arm64
- the cask `llmseal` in [Naveenchand06/homebrew-tap](https://github.com/Naveenchand06/homebrew-tap)
- signed build provenance for the archives and the image

## Once, before the first release

1. Create a fine-grained personal access token with access to `homebrew-tap` only, and the permission **Contents: read and write**.
2. Add it to the llmseal repository as the Actions secret `HOMEBREW_TAP_GITHUB_TOKEN`.

```sh
gh secret set HOMEBREW_TAP_GITHUB_TOKEN --repo naveenchand06/llmseal
```

3. After the first release, set the `llmseal` package on GitHub to public. New packages are private.

## Every release

First raise the version in the install commands: `VERSION` in `site/src/data.js`, and the Download and Docker commands in `README.md`.

```sh
make snapshot                  # optional: build all binaries locally, publish nothing
git tag -a v1.0.0 -m v1.0.0
git push origin v1.0.0
```

A tag such as `v1.0.0-rc.1` is a pre-release: it does not change Homebrew or the `latest` image. Use one to try the workflow.

Never move a published tag. Fix the problem and release the next version.

## Verifying a download

```sh
gh attestation verify llmseal_1.0.0_linux_amd64.tar.gz --repo naveenchand06/llmseal
gh attestation verify oci://ghcr.io/naveenchand06/llmseal:v1.0.0 --repo naveenchand06/llmseal
```

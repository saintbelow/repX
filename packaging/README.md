# Packaging

One release builds each binary once. Everything here wraps those same files, and
each manifest carries their SHA-256.

## What a `v*` tag publishes

| Where | Made by | Needs |
|---|---|---|
| GitHub release: binaries, installers, Linux packages, Scoop manifest | `release.yml` | nothing |
| Container image at `ghcr.io/saintbelow/repx` | `Dockerfile` | nothing |
| npm: `@saintbelow/repx` | `npm/build.mjs` | secret `NPM_TOKEN` |
| Homebrew: `saintbelow/tap`, with bottles from the release | `build.py` | repository `saintbelow/homebrew-tap`, secret `TAP_TOKEN` that can push to it |
| PyPI: `repx-cli` | `build.py` | secret `PYPI_TOKEN` |
| Chocolatey: `repx` | `build.py` | secret `CHOCOLATEY_KEY`; new packages are reviewed by people |

A job whose secret is missing is skipped and says so. The rest of the release
continues.

## What a person submits

These belong to other projects. The release has ready manifests in
`repx-manifests.tar.gz`.

| Where | How |
|---|---|
| winget | Pull request to `microsoft/winget-pkgs` with `winget/`, under `manifests/s/saintbelow/repX/VERSION/` |
| AUR | Push `aur/` to `ssh://aur@aur.archlinux.org/repx-bin.git` |

Homebrew core, nixpkgs, Debian and Fedora have their own rules about who may
package a program and how well known it must be. They come later, if at all.

## Try it without releasing

```bash
# DIST holds repx-vVERSION-TARGET.tar.gz (.zip for Windows) for every target.
python3 packaging/build.py 0.2.0 DIST OUT

uvx --from OUT/wheels/*macosx*arm64.whl repx version
```

The installers read `REPX_FROM` instead of GitHub, so a local web server laid out
like the releases page can stand in for it.

#!/bin/sh
# Install repx on macOS or Linux:
#
#   curl -fsSL https://github.com/saintbelow/repX/releases/latest/download/install.sh | sh
#
# Puts one program in ~/.local/bin (or $REPX_BIN). REPX_VERSION=v0.2.0 picks a
# release. The download is checked against its published SHA-256 before use.
set -eu

main() {
  from=${REPX_FROM:-https://github.com/saintbelow/repX/releases}
  bin=${REPX_BIN:-$HOME/.local/bin}
  case $(uname -s) in
    Darwin) os=apple-darwin ;;
    Linux) os=unknown-linux-musl ;;
    *) fail "no prebuilt repx for $(uname -s); build it with: cargo install --git https://github.com/saintbelow/repX repx-cli" ;;
  esac
  case $(uname -m) in
    arm64 | aarch64) cpu=aarch64 ;;
    x86_64 | amd64) cpu=x86_64 ;;
    *) fail "no prebuilt repx for $(uname -m)" ;;
  esac
  # A shell under Rosetta reports x86_64 on an Apple silicon Mac.
  if [ "$os$cpu" = apple-darwinx86_64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then cpu=aarch64; fi

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  tag=${REPX_VERSION:-}
  if [ -z "$tag" ]; then
    get "$from/latest/download/VERSION" "$work/VERSION" || fail "can't reach $from"
    tag=$(cat "$work/VERSION")
  fi
  case $tag in v[0-9]*) ;; *) fail "unexpected version '$tag'" ;; esac
  name=repx-$tag-$cpu-$os
  echo "Downloading $name"
  get "$from/download/$tag/$name.tar.gz" "$work/repx.tar.gz" || fail "$tag has no build for this machine"
  get "$from/download/$tag/$name.sha256" "$work/sum" || fail "the checksum is missing"
  want=$(cut -d' ' -f1 < "$work/sum")
  got=$( (sha256sum "$work/repx.tar.gz" 2>/dev/null || shasum -a 256 "$work/repx.tar.gz") | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$got" ] || fail "the download doesn't match its checksum; nothing was installed"
  tar -xzf "$work/repx.tar.gz" -C "$work" repx
  mkdir -p "$bin"
  # Replace by rename, so a running repx isn't overwritten.
  cp "$work/repx" "$bin/.repx.new" && chmod 755 "$bin/.repx.new" && mv -f "$bin/.repx.new" "$bin/repx"
  echo "Installed $("$bin/repx" version) to $bin/repx"
  case :$PATH: in *:"$bin":*) ;; *) echo "Add $bin to your PATH to run it as repx." ;; esac
}

get() {
  if command -v curl > /dev/null; then curl -fsSL --retry 2 "$1" -o "$2"; else wget -qO "$2" "$1"; fi
}
fail() { echo "repx: $1" >&2; exit 1; }

# Called last, so a download cut short runs nothing.
main

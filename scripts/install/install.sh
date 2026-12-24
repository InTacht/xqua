#!/bin/sh
# Install the xqua CLI. Run once per machine:
#   curl -fsSL https://xqua.dev/install.sh | sh
# Pin a release:
#   curl -fsSL https://xqua.dev/install.sh | sh -s -- v0.1.2
# It edits no shell startup file; when the install directory is not on PATH it
# prints the line to add. Later updates are `xqua upgrade`, not this script.
#
# The body lives in main so a truncated `curl | sh` stream is not executed.
# Source of truth. The release automation publishes this file with the archives;
# edit here, never in a published copy.

main() {
  set -eu

  # Optional $1 is a version (a leading v is ignored). XQUA_VERSION is the
  # fallback when no argument is passed. `latest` is always a production
  # release; a preview (prerelease) installs only when pinned:
  #   sh install.sh v0.2.0-rc.1
  #   XQUA_VERSION=0.2.0-rc.1 sh install.sh
  if [ $# -gt 1 ]; then
    echo "xqua install: usage: install.sh [version]" >&2
    exit 2
  fi
  version="${1:-${XQUA_VERSION:-}}"

  # Where the releases live. The override exists for tests against a local
  # fixture; the published releases are the default.
  RELEASES="${XQUA_RELEASES_URL:-https://github.com/InTacht/xqua/releases}"

  os=$(uname -s)
  arch=$(uname -m)
  case "$os:$arch" in
    Darwin:arm64) triple=aarch64-apple-darwin ;;
    Darwin:x86_64)
      echo "xqua install: macOS x86_64 (Intel) is not supported; Apple Silicon (arm64) is required" >&2
      exit 1
      ;;
    Linux:x86_64) triple=x86_64-unknown-linux-gnu ;;
    Linux:aarch64 | Linux:arm64) triple=aarch64-unknown-linux-gnu ;;
    *)
      echo "no xqua build for $os $arch" >&2
      exit 1
      ;;
  esac
  archive="xqua-$triple.tar.gz"

  # The Linux archives are built on Ubuntu 22.04 and link against glibc, so
  # they need glibc 2.35 or newer. Check before downloading anything.
  NEED_GLIBC=2.35
  if [ "$os" = Linux ]; then
    have_glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{ print $2 }')
    if [ -z "$have_glibc" ]; then
      echo "xqua install: the Linux build needs glibc $NEED_GLIBC or newer, and this system reports no glibc version." >&2
      echo "musl-based systems such as Alpine are not supported by the prebuilt binary. Build from source instead: https://github.com/InTacht/xqua#install" >&2
      exit 1
    fi
    if ! printf '%s %s\n' "$have_glibc" "$NEED_GLIBC" | awk '{
      split($1, have, "."); split($2, need, ".")
      exit !(have[1] > need[1] || (have[1] == need[1] && have[2] + 0 >= need[2] + 0))
    }'; then
      echo "xqua install: the Linux build needs glibc $NEED_GLIBC or newer; this system has glibc $have_glibc." >&2
      echo "Build from source instead: https://github.com/InTacht/xqua#install" >&2
      exit 1
    fi
  fi

  # SHA-256 of a file, with whichever tool the machine has.
  sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$1" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 "$1" | awk '{ print $1 }'
    elif command -v openssl >/dev/null 2>&1; then
      openssl dgst -sha256 "$1" | awk '{ print $NF }'
    else
      echo "no SHA-256 tool found (sha256sum, shasum or openssl)" >&2
      return 1
    fi
  }

  # A pinned version names the release directory; otherwise latest serves it.
  if [ -n "$version" ]; then
    base="$RELEASES/download/v${version#v}"
  else
    base="$RELEASES/latest/download"
  fi

  tmpdir=$(mktemp -d)
  trap 'rm -rf "$tmpdir"' EXIT

  # A missing release must stop the install with a plain message, not leave a
  # bare curl error behind.
  download() {
    if ! curl -fsSL --connect-timeout 15 -o "$2" "$1"; then
      echo "xqua install: could not download $1" >&2
      echo "No xqua release may be published yet, or the network is unreachable." >&2
      echo "Build from source instead: https://github.com/InTacht/xqua#install" >&2
      exit 1
    fi
  }

  download "$base/SHA256SUMS" "$tmpdir/SHA256SUMS"
  download "$base/$archive" "$tmpdir/$archive"

  expected=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$tmpdir/SHA256SUMS")
  if [ -z "$expected" ]; then
    echo "SHA256SUMS has no checksum for $archive" >&2
    exit 1
  fi
  actual=$(sha256_of "$tmpdir/$archive")
  if [ "$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')" != "$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')" ]; then
    echo "checksum mismatch for $archive" >&2
    echo "  expected $expected" >&2
    echo "  got      $actual" >&2
    exit 1
  fi

  dest="${XQUA_INSTALL_DIR:-$HOME/.local/bin}"
  mkdir -p "$dest"
  # Only the binary goes on PATH; the archive's LICENSE and
  # THIRD_PARTY_NOTICES.md stay in the archive.
  tar -xzf "$tmpdir/$archive" -C "$dest" xqua
  chmod +x "$dest/xqua"
  echo "installed xqua $triple to $dest/xqua"
  case ":$PATH:" in
    *":$dest:"*)
      echo "run: xqua --help"
      ;;
    *)
      # The startup file of the login shell, and the line that puts $dest on
      # PATH there. Nothing is written; the user adds the line.
      # SHELL is unset in many containers.
      shell="${SHELL:-}"
      shell="${shell##*/}"
      case "$shell" in
        zsh) rc="${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash) if [ "$os" = Darwin ]; then rc="$HOME/.bash_profile"; else rc="$HOME/.bashrc"; fi ;;
        fish) rc="$HOME/.config/fish/config.fish" ;;
        *) rc="$HOME/.profile" ;;
      esac
      if [ "$shell" = fish ]; then
        line="fish_add_path \"$dest\""
      else
        line="export PATH=\"$dest:\$PATH\""
      fi
      echo "$dest is not on PATH. Add this line to $rc, then open a new shell:"
      echo "  $line"
      echo "Then run: xqua --help"
      ;;
  esac
}

main "$@"

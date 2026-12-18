#!/bin/sh
# Install the latest flytrap release.
#   curl -fsSL https://raw.githubusercontent.com/safenow-ai/flytrap/main/install.sh | sh
# Env: FLYTRAP_VERSION (e.g. 0.1.0; default: the latest release), FLYTRAP_INSTALL_DIR (default /usr/local/bin, else ~/.local/bin).
set -eu

REPO="safenow-ai/flytrap"
BASE="${FLYTRAP_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download}"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in linux|darwin) ;; *) echo "unsupported OS: $os (use the Windows zip from the releases page)" >&2; exit 1 ;; esac
arch=$(uname -m)
case "$arch" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) echo "unsupported architecture: $arch" >&2; exit 1 ;; esac

RELEASES="${FLYTRAP_RELEASES_URL:-https://github.com/$REPO/releases}"

# The latest release, from the releases/latest redirect (…/tag/vX.Y.Z). That needs no GitHub API call,
# so shared CI runners and office networks don't hit the API's per-IP rate limit. The API is the
# fallback, authenticated when GITHUB_TOKEN is set.
latest_version() {
  url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$RELEASES/latest" 2>/dev/null || true)
  case "$url" in
    */tag/*) echo "${url##*/tag/}"; return ;;
  esac
  api="https://api.github.com/repos/$REPO/releases/latest"
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    json=$(curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" "$api" 2>/dev/null || true)
  else
    json=$(curl -fsSL "$api" 2>/dev/null || true)
  fi
  printf '%s\n' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1
}

version="${FLYTRAP_VERSION:-}"
if [ -z "$version" ]; then
  version=$(latest_version)
  [ -n "$version" ] || { echo "could not find the latest release (set FLYTRAP_VERSION, e.g. 0.1.0)" >&2; exit 1; }
fi
version="${version#v}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
archive="flytrap_${version}_${os}_${arch}.tar.gz"
echo "Downloading flytrap $version ($os/$arch)"
curl -fsSL "$BASE/v$version/$archive" -o "$tmp/$archive"
curl -fsSL "$BASE/v$version/checksums.txt" -o "$tmp/checksums.txt"

expected=$(grep " $archive\$" "$tmp/checksums.txt" | cut -d' ' -f1)
[ -n "$expected" ] || { echo "no checksum for $archive" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "$tmp/$archive" | cut -d' ' -f1)
else actual=$(shasum -a 256 "$tmp/$archive" | cut -d' ' -f1); fi
[ "$expected" = "$actual" ] || { echo "checksum mismatch for $archive" >&2; exit 1; }

tar -xzf "$tmp/$archive" -C "$tmp" flytrap
dir="${FLYTRAP_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
install -m 0755 "$tmp/flytrap" "$dir/flytrap"
echo "Installed $("$dir/flytrap" version) to $dir/flytrap"
case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to your PATH." ;; esac
echo "Next: flytrap up"

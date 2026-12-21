#!/bin/sh
# Build the xqua.dev static site from the page in public/ and theme.css.
#
#   ./build.sh              # write dist/
#   ./build.sh --dry-run    # print the plan only
#
# The page is static HTML, CSS and one inline script block; it reads and
# works with scripts disabled. __XQUA_VERSION__ in public/index.html is
# replaced with the [workspace.package] version from ../Cargo.toml.
# XQUA_VERSION overrides that version when set.
set -eu

ROOT=$(cd "$(dirname "$0")" && pwd)
PUBLIC=$ROOT/public
OUT=$ROOT/dist
THEME=$ROOT/theme.css
MANIFEST=$ROOT/../Cargo.toml
DRY_RUN=0

case "${1:-}" in
  "") ;;
  --dry-run) DRY_RUN=1 ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

# SemVer 2.0.0. Numeric identifiers reject leading zeros. Build metadata
# may contain leading zeros. Exits 0 when valid.
is_semver() {
  printf '%s\n' "$1" | awk '
    function bad_num(s) {
      return (s !~ /^[0-9]+$/) || (length(s) > 1 && substr(s, 1, 1) == "0")
    }
    function idents(s, check_num,    n, i, id) {
      if (s == "" || substr(s, 1, 1) == "." || substr(s, length(s), 1) == ".") return 0
      n = split(s, ids, ".")
      for (i = 1; i <= n; i++) {
        id = ids[i]
        if (id !~ /^[0-9A-Za-z-]+$/) return 0
        if (check_num && id ~ /^[0-9]+$/ && bad_num(id)) return 0
      }
      return 1
    }
    function semver(v,    core, pre, plus) {
      if (v == "" || v ~ /[[:space:]]/) return 0
      if (index(v, "+") > 0) {
        plus = substr(v, index(v, "+") + 1)
        v = substr(v, 1, index(v, "+") - 1)
        if (!idents(plus, 0)) return 0
      }
      if (index(v, "-") > 0) {
        pre = substr(v, index(v, "-") + 1)
        core = substr(v, 1, index(v, "-") - 1)
        if (!idents(pre, 1)) return 0
      } else {
        core = v
      }
      n = split(core, p, ".")
      if (n != 3) return 0
      for (i = 1; i <= 3; i++) if (bad_num(p[i])) return 0
      return 1
    }
    { exit semver($0) ? 0 : 1 }
  '
}

# First version = "..." inside [workspace.package] only.
read_workspace_version() {
  awk '
    /^\[workspace\.package\][[:space:]]*$/ { sec = 1; next }
    /^\[/ { sec = 0 }
    sec && /^[[:space:]]*version[[:space:]]*=[[:space:]]*"/ {
      line = $0
      sub(/^[[:space:]]*version[[:space:]]*=[[:space:]]*"/, "", line)
      sub(/".*/, "", line)
      print line
      exit
    }
  ' "$1"
}

if [ "${XQUA_VERSION+x}" = x ]; then
  VERSION=$XQUA_VERSION
else
  if [ ! -f "$MANIFEST" ]; then
    echo "error: missing $MANIFEST" >&2
    exit 1
  fi
  VERSION=$(read_workspace_version "$MANIFEST")
fi

if [ -z "$VERSION" ] || ! is_semver "$VERSION"; then
  echo "error: invalid SemVer version: ${VERSION:-<empty>}" >&2
  exit 1
fi

echo "plan: xqua.dev"
echo "  page in:    $PUBLIC/index.html, $PUBLIC/404.html, $PUBLIC/site.css, $PUBLIC/og.png, $PUBLIC/_redirects"
echo "  tokens in:  $THEME"
echo "  version: $VERSION"
echo "  out:        $OUT"

if [ "$DRY_RUN" = 1 ]; then
  echo "dry run: nothing written, nothing deployed"
  exit 0
fi

for f in "$PUBLIC/index.html" "$PUBLIC/404.html" "$PUBLIC/site.css" "$PUBLIC/og.png" "$PUBLIC/_redirects" "$THEME"; do
  if [ ! -f "$f" ]; then
    echo "error: missing $f" >&2
    exit 1
  fi
done

rm -rf "$OUT"
mkdir -p "$OUT"
cp -R "$PUBLIC"/. "$OUT"/
cp "$THEME" "$OUT/theme.css"

# Substitute only the built homepage. & and \ are special to awk gsub; SemVer
# contains neither.
awk -v ver="$VERSION" '{ gsub(/__XQUA_VERSION__/, ver); print }' \
  "$OUT/index.html" > "$OUT/index.html.tmp"
mv "$OUT/index.html.tmp" "$OUT/index.html"

if grep -q '__XQUA_VERSION__' "$OUT/index.html"; then
  echo "error: __XQUA_VERSION__ remains in $OUT/index.html" >&2
  exit 1
fi

echo "built xqua.dev in $OUT"

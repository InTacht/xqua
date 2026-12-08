#!/bin/sh
# Build the xqua.dev static site from the page in public/ and theme.css.
#
#   ./build.sh              # write dist/
#   ./build.sh --dry-run    # print the plan only
#
# Everything the site needs lives in this directory. The page is static HTML,
# CSS and one inline script block; it reads and works with scripts disabled.
set -eu

ROOT=$(cd "$(dirname "$0")" && pwd)
PUBLIC=$ROOT/public
OUT=$ROOT/dist
THEME=$ROOT/theme.css
DRY_RUN=0

case "${1:-}" in
  "") ;;
  --dry-run) DRY_RUN=1 ;;
  *) echo "usage: $0 [--dry-run]" >&2; exit 2 ;;
esac

echo "plan: xqua.dev"
echo "  page in:    $PUBLIC/index.html, $PUBLIC/404.html, $PUBLIC/site.css, $PUBLIC/_redirects"
echo "  tokens in:  $THEME"
echo "  out:        $OUT"

if [ "$DRY_RUN" = 1 ]; then
  echo "dry run: nothing written, nothing deployed"
  exit 0
fi

for f in "$PUBLIC/index.html" "$PUBLIC/404.html" "$PUBLIC/site.css" "$PUBLIC/_redirects" "$THEME"; do
  if [ ! -f "$f" ]; then
    echo "error: missing $f" >&2
    exit 1
  fi
done

rm -rf "$OUT"
mkdir -p "$OUT"
cp -R "$PUBLIC"/. "$OUT"/
cp "$THEME" "$OUT/theme.css"

echo "built xqua.dev in $OUT"

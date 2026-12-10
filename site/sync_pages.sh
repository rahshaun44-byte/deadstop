#!/usr/bin/env bash
# Copy the product page (and nothing else) into the GitHub Pages repo. Source code stays here.
# Usage: site/sync_pages.sh [PAGES_DIR]   (default ~/deadstop-site). Commits locally; never pushes.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-$HOME/deadstop-site}"
[ -d "$DEST/.git" ] || { echo "no git repo at $DEST" >&2; exit 1; }
cp "$REPO/site/index.html" "$DEST/index.html"
touch "$DEST/.nojekyll"
git -C "$DEST" add index.html .nojekyll
if git -C "$DEST" diff --cached --quiet; then echo "pages copy already up to date"; exit 0; fi
git -C "$DEST" commit -q -m "page: sync from deadstop $(git -C "$REPO" rev-parse --short HEAD)"
git -C "$DEST" log --oneline -1

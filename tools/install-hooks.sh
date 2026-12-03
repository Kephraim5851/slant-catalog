#!/bin/sh
# Point git at the committed hooks. Run once per clone; npm install runs it too.
set -e
cd "$(cd "$(dirname "$0")/.." && pwd)"
[ -d .git ] || exit 0
git config core.hooksPath .githooks
chmod +x .githooks/* tools/attribution_grep.py
echo "hooks installed: $(git config core.hooksPath)"

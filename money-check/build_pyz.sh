#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Builds money-check.pyz, the one file the console installs: a zipapp of money_check.py and core_expected.py that runs
# with `python3 -I money-check.pyz <flags>` (exit code money_check's own). The member times (in UTC: a zip stores local
# time) and modes (0644) are fixed, so the same sources give the same bytes under any umask and time zone; the file
# itself is 0755. Usage: build_pyz.sh <output file>
set -euo pipefail
export TZ=UTC
OUT=${1:?usage: build_pyz.sh <output file>}
HERE=$(cd "$(dirname "$0")" && pwd)
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp "$HERE/money_check.py" "$HERE/core_expected.py" "$STAGE/"
printf 'import sys\nimport money_check\nsys.exit(money_check.main())\n' > "$STAGE/__main__.py"
chmod 0644 "$STAGE"/*
touch -d '1980-01-02 00:00:00 UTC' "$STAGE"/*
python3 -m zipapp "$STAGE" -p '/usr/bin/env python3' -o "$OUT"
chmod 0755 "$OUT"
# It starts: --help exits 0, --describe prints one JSON object (what the package manifest is written from), a run
# without flags is refused as an operational error (1), never green
python3 -I "$OUT" --help >/dev/null
python3 -I "$OUT" --describe | python3 -I -c 'import json, sys; assert isinstance(json.load(sys.stdin), dict)'
rc=0
python3 -I "$OUT" >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 1 ] || { echo "build_pyz.sh: $OUT without flags exited $rc, expected 1" >&2; exit 1; }
echo "built $OUT ($(sha256sum "$OUT" | cut -d' ' -f1))"

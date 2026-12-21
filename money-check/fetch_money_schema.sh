#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fetches the core money schema money-check's names are pinned to (core_expected.MONEY_SCHEMA: repository and git blob)
# into <output file>, for the tests that compare the pin with the file (MONEY_CHECK_SCHEMA_XML). Needs gh with a token.
# Usage: fetch_money_schema.sh <output file>
set -euo pipefail
OUT=${1:?usage: fetch_money_schema.sh <output file>}
HERE=$(cd "$(dirname "$0")" && pwd)
read -r REPO BLOB < <(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import core_expected as c; print(c.MONEY_SCHEMA["repo"], c.MONEY_SCHEMA["blob"])' "$HERE")
gh api "repos/${REPO}/git/blobs/${BLOB}" -H "Accept: application/vnd.github.raw" > "$OUT"
echo "fetched ${REPO} blob ${BLOB} to ${OUT} ($(sha256sum "$OUT" | cut -d' ' -f1))"

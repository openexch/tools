#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The arm64 self-check of the new binaries. Runs on the box with bash and
# coreutils only (the box has no Python guarantee). Changes nothing: it reads, and the self-check starts each binary
# twice, once to print its version and once with an empty environment, which every one of them must refuse before it
# binds, connects or writes anything.
#
# usage: box_check.sh selfcheck <scratch dir> <expect file>
#
# selfcheck  <scratch dir> holds the binaries fetched for the check (nothing else runs from it); <expect file> is the
#            output of `arm64_sibling.py expect`: one `<name> <sha256> <source sha>` line per binary, from the accepted
#            arm64 sibling of the cut. Per binary:
#              1. the file's sha256 equals the expected one          else `sha256 differs from the sibling manifest: <name>`
#              2. it is an arm64 ELF (e_machine 183)                 else `not an arm64 ELF: <name>`
#              3. `<name> --version` prints `source <sha>`, the cut's  else `source sha differs from the cut: <name>`
#              4. with an empty environment it exits 78               else `bad config not refused with 78: <name>`
#              5. and the refusal names the expected key              else `refusal does not name <key>: <name>`
#            Prints one OK or FAIL line per binary (a FAIL line is the exact text; an indented detail line may
#            follow), then `SELFCHECK PASS` (exit 0) or `SELFCHECK FAIL` (exit 1).
#            BOX_ELF_MACHINE (default 183, EM_AARCH64) is the e_machine step 2 requires; `none` skips step 2, for the
#            unit test's stub binaries only.
#
# Exit codes: 0 pass, 1 a check failed, 64 usage.
set -uo pipefail

# The key each binary's refusal of an empty environment must name (the first required setting of each).
expected_key() {
    case "$1" in
        oe-gateway) echo GATEWAY_DRIVER_MODE ;;
        oe-stream) echo STREAM_DRIVER_MODE ;;
        oe-projector) echo HISTORY_PROJECTOR_DRIVER_MODE ;;
        oe-marketdata) echo MD_DRIVER_MODE ;;
        market-sim) echo SIM_STREAM_URL ;;
        obs-sampler) echo OBS_SAMPLER_CONFIG ;;
        *) return 1 ;;
    esac
}

usage() {
    sed -n '2,/^set -uo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
    exit 64
}

selfcheck() {
    local dir=$1 expect=$2 machine=${BOX_ELF_MACHINE:-183}
    [ -d "$dir" ] || { echo "no scratch directory: $dir" >&2; exit 64; }
    [ -f "$expect" ] || { echo "no expect file: $expect" >&2; exit 64; }
    local failed=0 checked=0 name sha source rest
    while read -r name sha source rest; do
        case "$name" in ''|'#'*) continue ;; esac
        if [ -z "$sha" ] || [ -z "$source" ] || [ -n "$rest" ]; then
            echo "FAIL malformed expect line: $name $sha $source $rest"; failed=1; continue
        fi
        checked=$((checked + 1))
        local bin="$dir/$name" why="" key out rc got_source got_machine
        if ! key=$(expected_key "$name"); then
            echo "FAIL $name: no refusal key known for this binary"; failed=1; continue
        fi
        if [ ! -f "$bin" ]; then
            echo "FAIL missing from the scratch directory: $name"; failed=1; continue
        fi
        if [ "$(sha256sum "$bin" | cut -d' ' -f1)" != "$sha" ]; then
            echo "FAIL sha256 differs from the sibling manifest: $name"; failed=1; continue
        fi
        if [ "$machine" != none ]; then
            got_machine=$(od -An -tu2 -j18 -N2 "$bin" 2>/dev/null | tr -d ' ')
            if [ "$(head -c4 "$bin" | od -An -tx1 | tr -d ' ')" != 7f454c46 ] || [ "$got_machine" != "$machine" ]; then
                echo "FAIL not an arm64 ELF: $name"; echo "  e_machine ${got_machine:-none}, required $machine"
                failed=1; continue
            fi
        fi
        [ -x "$bin" ] || { echo "FAIL not executable: $name"; failed=1; continue; }
        out=$(cd "$dir" && env -i timeout 10 "./$name" --version 2>&1); rc=$?
        got_source=$(printf '%s\n' "$out" | sed -n 's/.* source \([0-9a-f]\{40\}\).*/\1/p' | head -n1)
        if [ "$rc" -ne 0 ] || [ "$got_source" != "$source" ]; then
            echo "FAIL source sha differs from the cut: $name"
            echo "  reported ${got_source:-nothing} (exit $rc), the cut names $source"
            failed=1; continue
        fi
        out=$(cd "$dir" && env -i timeout 10 "./$name" 2>&1); rc=$?
        if [ "$rc" -ne 78 ]; then
            echo "FAIL bad config not refused with 78: $name"; echo "  exit $rc"; failed=1; continue
        fi
        if ! printf '%s\n' "$out" | grep -qF "$key"; then
            echo "FAIL refusal does not name $key: $name"; failed=1; continue
        fi
        echo "OK $name sha256 $sha source $got_source; empty environment refused with 78 naming $key"
    done < "$expect"
    if [ "$checked" -eq 0 ]; then
        echo "FAIL the expect file lists no binary"; failed=1
    fi
    if [ "$failed" -ne 0 ]; then echo "SELFCHECK FAIL"; return 1; fi
    echo "SELFCHECK PASS ($checked binaries)"
}

case "${1:-}" in
    selfcheck) [ $# -eq 3 ] || usage; selfcheck "$2" "$3" ;;
    *) usage ;;
esac

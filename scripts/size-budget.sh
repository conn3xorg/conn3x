#!/usr/bin/env bash
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Check conn3x's size budgets: one for the converters, one for the rest of
# conn3x over the tofu it is built from. CI runs this; run it before pushing
# and you get the same numbers.
#
#   scripts/size-budget.sh
#
# Both binaries are built for linux/amd64 without cgo or VCS stamps, so the
# host doesn't matter. The embedded agents are left out byte for byte, and
# internal/conn3x/sizebudget sums sections and symbols rather than file
# sizes, so neither the agents nor page rounding move the numbers. The
# converters' share of Go's function tables counts toward their budget.
set -euo pipefail

# Before #2094 the check used file sizes and symbol names alone, so the
# converters' function tables landed on the rest, and its budget was raised
# for converter work three times (3,500 to 3,850 KB). Measured this way, on
# main at 731d1201, the converters were 3,937 KB and the rest 2,222 KB.
converter_budget=4100000
rest_budget=2300000

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$root"

export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
bash scripts/build-conn3x.sh "$work/conn3x" -buildvcs=false > /dev/null
go build -trimpath -buildvcs=false -o "$work/tofu" ./cmd/tofu

shopt -s nullglob
agents=(internal/conn3x/agent/payload/conn3x-agent-*)
[ ${#agents[@]} -gt 0 ] || { echo "found no embedded agents to subtract" >&2; exit 1; }
a=$(($(cat "${agents[@]}" | wc -c)))

read -r k rest < <(env -u GOOS -u GOARCH go run ./internal/conn3x/sizebudget -skip "$a" "$work/conn3x" "$work/tofu")
echo "agents: $((a / 1000)) KB, left out"
echo "converters: $((k / 1000)) KB, of a $((converter_budget / 1000)) KB budget"
echo "the rest: $((rest / 1000)) KB over tofu, of a $((rest_budget / 1000)) KB budget"
[ "$k" -gt 0 ] || { echo "found no converter symbols to measure" >&2; exit 1; }
[ "$k" -le "$converter_budget" ] || { echo "the converters are more than $((converter_budget / 1000)) KB" >&2; exit 1; }
[ "$rest" -le "$rest_budget" ] || { echo "conn3x without its agents and converters is more than $((rest_budget / 1000)) KB bigger than the tofu it is built from" >&2; exit 1; }

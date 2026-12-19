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
# converters' own function tables and the string data only they use count
# toward their budget.

# Under sh the bash below fails to parse, and the check would pass unrun.
if [ -z "${BASH_VERSION:-}" ]; then
  echo "size-budget.sh: run it with bash, not sh" >&2
  exit 2
fi
set -euo pipefail

# Before #2094 the check used file sizes and symbol names alone, so the
# converters' function tables landed on the rest, and its budget was raised
# for converter work three times (3,500 to 3,850 KB). #2111 split the
# function tables by code share; #2112 splits them per function and gives
# the converters their string data. Measured this way, on main at 8c8714c1,
# the converters were 3,654 KB and the rest 2,572 KB.
# 3,820 KB: room for the secret fixes of #2200, which follow every path a
# secret can take to the output. The converters were 3,790 KB on main at
# a3b77d07 and 3,800 KB with the first of those fixes at 06d9eb32.
# 3,832 KB: luks_device (#2209) added its converter on main while the
# #2200 fixes were open. Rebased onto it at e93366b6, the converters were
# 3,824 KB, over 3,820; this leaves about 8 KB for the dynamic-lookup
# forms still open in #2200.
# 3,843 KB: room for zfs_dataset's converter (#1963), about 10 KB, and
# 5 KB to spare. The converters were 3,828 KB on main at 0b42ef79 and
# 3,838 KB with it.
# 3,851 KB: room for win_package's EXE installs (#1971), about 7 KB, and
# 5 KB to spare. The converters were 3,839 KB on main at e5d64331 and
# 3,846 KB with them.
# 3,879 KB: room for the secret fixes of #2220, which follow a secret
# through a play's role calls, per-host inventory values, variable names
# built at run time, include_vars by a Jinja name and play includes the
# scan can't read, about 24 KB, and 5 KB to spare. The converters were
# 3,850 KB on main at eb5c255c and 3,874 KB with them.
# 3,901 KB: room for the fixes from #2220's security scan: one rule for
# every include_vars name, the walk of each place Ansible looks, roles
# run by other roles or found by roles_path, and more built-name forms,
# about 19 KB, and 5 KB to spare. The converters were 3,877 KB at
# 98112798 and 3,896 KB with them.
# 3,907 KB: room for the fixes from #2220's rescan: the tree read for
# include_vars, a role run by another taking its callee's reads, and two
# more built-name forms, about 6 KB, and 5 KB to spare. The converters
# were 3,896 KB at 75598d33 and 3,902 KB with them.
# 3,921 KB: room for the fixes from #2220's second rescan: the play's
# union of what its roles read, the first pass that reads them, and the
# tighter tree read, about 14 KB, and 5 KB to spare. The converters were
# 3,902 KB at da8e3ee2 and 3,916 KB with them.
# 3,934 KB: room for the fixes from #2220's third rescan: one tie graph
# of names for the whole conversion, read in a first pass, and the
# tighter fileglob and Jinja name matching, about 13 KB, and 5 KB to
# spare. The converters were 3,916 KB at 32a89847 and 3,929 KB with them.
converter_budget=3934000
# 2,740 KB: room for ssh_certificate (#1966), about 67 KB, and
# tls_locally_signed_cert (#1965), about 40 KB. The rest was 2,623 KB on
# main before either, 2,690 KB with ssh_certificate at 592731a9, and
# 2,731 KB with both. The converters' budget is unchanged: they were
# 3,767 KB at 592731a9 and 3,775 KB with both.
# 2,830 KB: room for kernel_args (#1962), about 91 KB. The rest was
# 2,731 KB on main at f5e41b01 and 2,823 KB at a3b77d07, with it. The
# converters were 3,790 KB there, up from 3,775 KB with #2201.
# 2,875 KB: room for luks_device (#1967), about 44 KB, and 5 KB to spare.
# The rest was 2,825 KB on main at a219dbc9 and 2,869 KB with it. The
# converters were 3,790 KB there and 3,795 KB with it.
# 2,892 KB: room for luks_device's checks on its tools, key slots and
# crypttab writes, about 18 KB, and 5 KB to spare. The rest was 2,869 KB
# at 66c65051 and 2,887 KB with them; the converters stayed at 3,795 KB.
# 2,904 KB: room for luks_device's partition checks and the UUID it keeps
# in state (#2212), about 9 KB, and 5 KB to spare. The rest was 2,890 KB
# on main at e93366b6 and 2,899 KB with them; the converters stayed at
# 3,795 KB.
# 2,948 KB: room for zfs_dataset (#1963), about 44 KB, and 5 KB to spare.
# The rest was 2,899 KB on main at 0b42ef79 and 2,943 KB with it.
# 2,955 KB: room for zfs_dataset's refusal to be replaced and its other
# review fixes, about 7 KB, and 5 KB to spare. The rest was 2,943 KB at
# bf70e8b6 and 2,950 KB with them.
# 2,987 KB: room for realm_join (#1968), about 32 KB, and 5 KB to spare.
# The rest was 2,950 KB on main at a41ead07 and 2,982 KB with it; the
# converters stayed at 3,838 KB.
# 2,992 KB: room for realm_join's checks that realmd answers and that no
# other domain's keytab or configuration is there, about 5 KB, and 5 KB
# to spare. The rest was 2,982 KB at a59b2b4a and 2,987 KB with them.
# 3,005 KB: room for password logins over SSH (#1974), about 11 KB, and
# 5 KB to spare. The rest was 2,989 KB on main at f98aa83c and 3,000 KB
# with them; the converters went from 3,838 KB to 3,839 KB.
# 3,020 KB: room for the review fixes to password logins (#2233): one
# try per account and password across hosts, telling a refusal from a
# host that hung up, and refusing a password file others could read,
# about 15 KB, and 5 KB to spare. The rest was 3,000 KB at dbecd109 and
# 3,015 KB with them; the converters stayed at 3,839 KB.
# 3,034 KB: room for the second round of review fixes to password logins
# (#2233): the default of counting a failure as a refusal, the cap on
# logins that end with no answer, and password files checked before they
# are read, about 14 KB, and 5 KB to spare. The rest was 3,015 KB at
# 66bd2ec5 and 3,029 KB with them; the converters stayed at 3,839 KB.
# 3,041 KB: room for the third round of review fixes to password logins
# (#2233): the handshake deadline through jump hosts, the per-host hold on
# tries in flight and the tighter disconnect rule, about 7 KB, and 5 KB to
# spare. The rest was 3,029 KB at ba14a6a4 and 3,036 KB with them; the
# converters stayed at 3,839 KB.
# 3,048 KB: room for #2239's fixes to password logins: hang-up runs that
# end at a gap, the code-prompt refusal and a wait that always gives the
# connection its time back, and 5 KB to spare. The rest was 3,040 KB on
# main at a727418c and 3,043 KB with them; the converters stayed at
# 3,839 KB.
# 3,054 KB: room for luks_device's follow-ups (#2211): crypttab checks
# before a format and after a removal, the partition-table and
# partition-start checks, and dd's byte count, about 7 KB, and 5 KB to
# spare. The rest was 3,042 KB on main at 3805c2f5 and 3,049 KB with
# them; the converters were 3,839 KB there and 3,837 KB with them.
# 3,081 KB: room for windows_package's EXE installers (#1971): the quoting
# of their arguments, the reading of an Uninstall key's command, the
# plan's check that it can run and the job that bounds an installer, and
# 5 KB to spare. The rest was 3,049 KB on main at 411048e0 and 3,076 KB
# with them.
# 3,106 KB: room for windows_archive (#1973), about 22 KB, and 5 KB to
# spare. The rest was 3,079 KB on main at b0f6c802 and 3,101 KB with it;
# the converters went from 3,846 KB to 3,847 KB.
# 3,140 KB: room for windows_hotfix (#1972), about 31 KB, and 5 KB to
# spare. The rest was 3,104 KB on main at e8a7a0af and 3,135 KB with it;
# the converters went from 3,847 KB to 3,850 KB.
# 3,148 KB: room for windows_hotfix's review fixes (#2257): the packages
# an .msu carried, kept in state so a cumulative update is found, the
# check that each installed, and refusing cabinet sets and device names,
# about 8 KB, and 5 KB to spare. The rest was 3,135 KB at 042c95c3 and
# 3,143 KB with them; the converters stayed at 3,850 KB.
# 3,153 KB: the #2220 fixes from its second rescan put the rest at
# 3,148 KB, from 3,147 KB at da8e3ee2, over its budget by under 1 KB;
# 5 KB to spare.
rest_budget=3153000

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

# A command substitution, not < <(...), so set -e sees sizebudget fail.
out=$(env -u GOOS -u GOARCH go run ./internal/conn3x/sizebudget -skip "$a" "$work/conn3x" "$work/tofu")
# Exactly one line of two integers; anything else is a broken run.
[[ $out =~ ^([0-9]+)\ (-?[0-9]+)$ ]] || { echo "sizebudget printed \"$out\", not one line of two numbers" >&2; exit 1; }
k=${BASH_REMATCH[1]} rest=${BASH_REMATCH[2]}
echo "agents: $((a / 1000)) KB, left out"
echo "converters: $((k / 1000)) KB, of a $((converter_budget / 1000)) KB budget"
echo "the rest: $((rest / 1000)) KB over tofu, of a $((rest_budget / 1000)) KB budget"
[ "$k" -gt 0 ] || { echo "found no converter symbols to measure" >&2; exit 1; }
[ "$k" -le "$converter_budget" ] || { echo "the converters are more than $((converter_budget / 1000)) KB" >&2; exit 1; }
[ "$rest" -le "$rest_budget" ] || { echo "conn3x without its agents and converters is more than $((rest_budget / 1000)) KB bigger than the tofu it is built from" >&2; exit 1; }

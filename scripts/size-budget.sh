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
# 3,858 KB: room for ios_user's converter (#1172), and 5 KB to spare.
# The converters were 3,853 KB with it, rebased onto main at 8c108a80.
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
# 3,971 KB: room for the fixes from #2220's fourth rescan: the graph's
# seeds and edges from each task's shape, the role defaults/ walk and
# the group_vars/ and host_vars/ read, about 37 KB, and 5 KB to spare.
# The converters were 3,929 KB at 27752e4f and 3,966 KB with them.
# 3,973 KB: the fifth rescan's fixes (the same graph under -role, linked
# main files, include_vars name:) brought them to 3,968 KB; 5 KB to
# spare.
# 3,979 KB: the allow-list for a Jinja include name in a role brought
# them to 3,974 KB, from 3,972 KB at d076d479; 5 KB to spare.
# 3,977 KB: dropping that allow-list brought them back to 3,972 KB.
# 3,986 KB: the allow-list of shapes the secret scan trusts, from
# #2220's fourteenth rescan, brought them to 3,981 KB; 5 KB to spare.
# 3,993 KB: the no_log gate in front of the secret scan, from #2220's
# fifteenth rescan, brought them to 3,988 KB; 5 KB to spare.
# 3,999 KB: the .git and hidden-argument fixes from #2220's eighteenth
# rescan brought them to 3,994 KB; 5 KB to spare.
# 4,005 KB: the rescan 19 and 20 fixes for #2220 brought them to
# 4,000 KB; 5 KB to spare.
# 4,010 KB: the hidden-argument allow-list from #2220's twenty-first
# rescan brought them to 4,005 KB; 5 KB to spare.
# 4,017 KB: the rescan 22 fixes for #2220 brought them to 4,012 KB; 5 KB
# to spare.
# 4,023 KB: the rescan 23 fixes for #2220 brought them to 4,018 KB; 5 KB
# to spare.
# 4,029 KB: the rescan 24 to 27 fixes for #2220 brought them to
# 4,024 KB; 5 KB to spare.
# 4,040 KB: the rescan 28 and 29 fixes for #2220, the builtin module
# list among them, brought them to 4,035 KB; 5 KB to spare.
# 4,049 KB: the rescan 30 and 31 fixes for #2220 brought them to
# 4,044 KB; 5 KB to spare.
# 4,055 KB: the rescan 32 to 34 fixes for #2220 brought them to
# just over 4,049 KB; 5 KB to spare.
# 4,065 KB: the rescan 35 and 36 fixes for #2220 brought them to
# 4,060 KB; 5 KB to spare.
# 4,071 KB: the rescan 37 fixes for #2220 brought them to 4,066 KB; 5 KB
# to spare.
# 4,131 KB: the rescan 39 fixes for #2220 brought them to 4,126 KB, from
# 4,070 KB at 535f733c: about 12 KB of code, and 44 KB of the embedded
# table of the arguments each Ansible module's argspec marks no_log,
# which the measure gives the converters; 5 KB to spare.
# 4,133 KB: the rescan 40 fixes brought them to 4,128 KB; 5 KB to spare.
# 4,135 KB: the rescan 41 fixes brought them to 4,130 KB; 5 KB to spare.
# 4,139 KB: rescan 43's fixes, rebased onto main at 6bc3e05f, brought
# them to 4,134 KB; 5 KB to spare.
# 4,140 KB: rescan 44's one secret gate brought them to 4,135 KB; 5 KB
# to spare.
# 4,149 KB: rescan 45's gate on every argument brought them to
# 4,144 KB; 5 KB to spare.
# 4,154 KB: rescan 46's gate on every task key brought them to just
# over 4,149 KB; 5 KB to spare.
# 4,388 KB: rescan 48's fixes brought them to 4,383 KB, from 4,149 KB
# at c088e1f1. About 12 KB of that is new; the rest, about 222 KB, the
# measure now counts as the converters' where it counted it as the
# rest's, which fell by as much: the two together grew 12 KB. 5 KB to
# spare.
# 4,393 KB: the quote and loop-item reads brought them to just over
# 4,388 KB; 5 KB to spare.
# 4,362 KB: rebased onto main at 121d7804 with rescan 49's fixes, the
# converters measure 4,357 KB, down from 4,407 KB before the rebase:
# the measure counts about 50 KB it put on the converters as the
# rest's (see rest_budget). 5 KB to spare.
# 4,372 KB: rescan 50's bounded fill, rebased onto main at b7855be5,
# brought them to 4,367 KB, from 4,357 KB; 5 KB to spare.
# 4,377 KB: rescan 51's byte-charged fill, rebased onto main at
# f14bbb33, brought them to just over 4,372 KB; 5 KB to spare.
# 4,374 KB: with plain values kept for a fill after Bearer, they measure
# 4,369 KB; 5 KB to spare.
# 4,377 KB: rescan 52's fixes, rebased onto main at 2fed34f6, put them
# at 4,372 KB; 5 KB to spare.
# 4,379 KB: rescan 53's fixes put them at 4,374 KB; 5 KB to spare.
# 4,350 KB: the structural rule replaces the fill, and rebased onto
# main at 7217e6e7 the converters measure 4,345 KB, down from 4,374 KB;
# 5 KB to spare.
# 4,354 KB: the rule's echo fixes put them at 4,349 KB; 5 KB to spare.
# 4,355 KB: rebased onto a4263828 with rescan 56's fixes, CI and a local
# build both measure the converters at 4,350 KB; 5 KB to spare.
# 4,367 KB: rescan 57's fixes put the converters at 4,362 KB in CI's
# build; 5 KB to spare.
# 4,575 KB: rebased onto 8655020e with rescan 58's fixes; the embedded
# table moved back into the converters' measure, which is 4,570 KB in
# CI's build and a local one; 5 KB to spare.
# 4,587 KB: rescan 59's fixes, rebased onto 817945a3, put the converters
# at 4,582 KB; 5 KB to spare.
# 4,592 KB: rescan 60's fixes, rebased onto 847e7426, put the converters
# at 4,587 KB; 5 KB to spare.
# 4,595 KB: the loop-item and list-shape fixes put the converters at
# 4,590 KB in CI's build; 5 KB to spare.
# 4,599 KB: rescan 61's fixes, rebased onto c90ef7dc, put the converters
# at 4,594 KB; 5 KB to spare.
# 4,588 KB: rescan 62's fix, rebased onto a531b6b4, puts the converters
# at 4,583 KB; 5 KB to spare.
# 4,604 KB: room for locale_gen's converter (#1979), rebased onto
# 6f925c03, which measures the converters at 4,599 KB; 5 KB to spare.
# 4,608 KB: mapping IOS become to enable with become_password_file
# (#2327) puts the converters at 4,603 KB; 5 KB to spare.
# 4,613 KB: rebased onto 23a69ffb (#2379), the include_vars name and
# path fixes put the converters at 4,608 KB; 5 KB to spare.
# 4,629 KB: the budget on computed defaults (#2386) puts the converters
# at 4,624 KB, up from 4,598 KB on main at 8c737e1a, while the rest fell
# from 3,373 KB to 3,348 KB: the binary grew 1 KB, and about 25 KB of
# unnamed read-only data that was the rest's is now reached only from
# converter code. 5 KB to spare.
# 4,638 KB: the fact memo (#2398) and the path prefix check (#2400) were
# each measured alone; together they put the converters at 4,633 KB in CI
# on main at bdb8fb0c. 5 KB to spare.
# 4,646 KB (26 Dec 2026): the TODO for a doas play with a become password
# (#1961), from ansible_doas_pass, an earlier play's facts or ansible.cfg
# too, grows the converters by about 4 KB: 4,621 KB locally on main at
# c215cc97 and 4,624 KB with it, against 4,638 KB in CI at 7edefd14, its
# first commit; 5 KB to spare.
# 4,658 KB (26 Dec 2026): pointing a sudo play with a become password at
# var.become_password_file (#2419), and ansible.cfg's inline ; comments
# (#2420), grow the converters by about 7 KB: 4,624 KB locally on main at
# b68472a1 and 4,631 KB with them, against up to 4,641 KB in CI on main
# lately. CI measured about 4,633 KB at 7b012228, so 25 KB to spare, not 5.
# 4,668 KB (27 Dec 2026): seeing a vaulted become password in group_vars or
# host_vars, the sudo TODO for a Vault-encrypted file, and doas kept off
# for one (#2423), grow the converters from 4,631 KB to between 4,642 and
# 4,652 KB locally on main at 7b012228, as the function table moves (the
# rest goes from 3,366 KB to between 3,352 and 3,363 KB), so CI's build
# should show up to about 4,662 KB; 5 KB to spare.
# 4,680 KB (28 Dec 2026): reading the whole inventory for a become
# password's key when a play's hosts: can't be resolved (#2438) grows
# the converters from 4,662,058 to 4,665,359 bytes locally on main at
# b0ebba29, and CI measured 4,667 KB at de1bde06, 1 KB under the old
# budget. The rest is room for #2430 and #2435, still open and
# unmeasured, at about the 4 KB that #1961 took, or the 7 KB that #2419
# and #2420 took together.
# 4,681 KB (29 Dec 2026): passing a play's become password file to the
# role circuits it calls (#2430) grows the converters from 4,673,127 to
# 4,677,554 bytes locally on main at f9f1bbed, and CI measured 4,677 KB
# at d9ef54c8, less than 3 KB under the old budget; 3 KB to spare.
# 4,684 KB (29 Dec 2026): giving the root facts data source the play's
# become password file, and naming the module calls in the may TODO
# (#2458), grow the converters from 4,677,554 to 4,680,849 bytes locally
# on main at 15bd4214, 151 bytes under the old budget, and the rest from
# 3,359,481 to 3,360,285 bytes; 3 KB to spare.
# 4,703 KB (29 Dec 2026): reading a Policyfile.lock.json for convert chef
# -policy (#540), with the fixes from its scan, grows the converters from
# 4,680,990 to 4,699,720 bytes locally on main at f356e71c, and the rest
# from 3,360,279 to 3,366,960 bytes; 3 KB to spare.
# 5,014 KB (29 Dec 2026): convert puppet -class (#541, PR 3 of its
# design) links the Puppet reader, internal/conn3x/convert/puppet/pp,
# into conn3x for the first time, with the catalog, the relationship
# graph and the manifest-order sort. Merged onto main at f2f3b444, it
# grows the converters from 4,699,720 to 5,010,367 bytes locally,
# 310,647 more: 116,714 bytes of the reader's own symbols (chef/ruby's
# are 116 KB) and 109,803 of the converter's, with their function
# tables and strings, after a pass that took 40,211 bytes off them,
# mostly by shrinking pp.Value from 184 to 104 bytes. 3,633 bytes to
# spare.
# 5,031 KB (29 Dec 2026): the fixes from #2469's scan, which keep secrets
# out of the output, cap a catalog's resources, text, values and
# relationships, read the main manifest's resource defaults and carry the
# Hiera note through variables, grow the converters from 5,010,367 to
# 5,027,455 bytes locally, 17,088 more, and the rest from 3,388,287 to
# 3,388,792, 3,208 bytes under its budget. 3,545 bytes to spare.
# 5,035 KB (29 Dec 2026): the fixes from #2469's rescan, a budget for all
# the text a catalog settles, every resource for review when the main
# manifest can't be read, the circuit's own TODO lines for modulepath
# notes, secret class names hidden and within cached, grow the converters
# from 5,027,455 to 5,031,168 bytes locally, 168 bytes over the old
# budget. 3,832 bytes to spare.
# 5,043 KB (29 Dec 2026): reading what an Unknown in the main manifest
# may set defaults for, the cycle named as OpenVox names it and within
# stopping at every container's end (#541) grow the converters from
# 5,031,308 to 5,039,400 bytes locally on main at 530918cf, 8,092 more;
# the rest goes from 3,389,651 to 3,389,144. 3,600 bytes to spare.
# 5,049 KB (29 Dec 2026): the fixes from that PR's scans, which leave
# for review what a defined type's or a class's resource defaults may
# change, and trust the main manifest by an allowlist, grow the
# converters from 5,039,400 to 5,045,944 bytes locally, 14,636 over main
# at 530918cf; the rest is 3,389,353. 3,056 bytes to spare.
# 5,052 KB (29 Dec 2026): the allowlist of pure functions, interpolations
# read the same way and => only in their arguments grow the converters
# from 5,045,944 to 5,048,017 bytes locally, 983 bytes under the old
# budget; the rest is 3,389,518. 3,983 bytes to spare.
# 5,080 KB (29 Dec 2026): convert puppet's file resources, in all four
# ensure forms, with sources copied from a module's files/ (#541), grow
# the converters from 5,050,278 to 5,075,490 bytes locally on main at
# ea30f6f2; the rest goes from 3,389,860 to 3,392,258. 4,510 bytes to
# spare.
# 5,111 KB (29 Dec 2026): convert puppet's exec resources, to command
# steps with their guards, cwd, path, environment, user and tries
# (#541, PR 5 of its design), grow the converters from 5,075,860 to
# 5,105,582 bytes locally on main at bcc9f4b0, 29,722 more, 13,541 of
# them the converter's one function. 5,418 bytes to spare.
# 5,115 KB (29 Dec 2026): the fixes from that PR's scan, which keep a
# word that may hold a secret out of its reasons, leave password flags on
# a command line for review and bound tries, grow the converters from
# 5,105,582 to 5,109,922 bytes locally. 5,078 bytes to spare.
# 5,120 KB (29 Dec 2026): the rescan's fixes, which read a command line
# as shell words and leave any that may pass a secret for review, and
# hide such an exec's title wherever a ref names it, grow the converters
# from 5,109,922 to 5,114,895 bytes locally. 5,105 bytes to spare.
# 5,131 KB (29 Dec 2026): the third scan's fixes, which find the
# program each -p belongs to through wrappers, read environment values
# and the forms a tool takes a secret in, and note on every exec that
# its command stays in plans and state, grow the converters from
# 5,114,895 to 5,126,018 bytes locally. 4,982 bytes to spare.
# 5,142 KB (29 Dec 2026): the fourth scan's fixes, which find the
# program in program position each -p belongs to, through wrappers and
# docker run's flags, and read more tools' password flags, grow the
# converters from 5,126,018 to 5,136,691 bytes locally. 5,309 bytes to
# spare.
# 5,148 KB (29 Dec 2026): the fifth scan's fixes, which read a command
# line as sh does and check each command another runs, a quoted word,
# a flag's value or what find's -exec runs, as one of its own, grow the
# converters from 5,136,691 to 5,143,137 bytes locally. 4,863 bytes to
# spare.
# 5,154 KB (30 Dec 2026): rebased onto main at cab508e7 (#2484), where
# the converters measure 5,078,913 bytes, and with the sixth scan's
# fixes, which read what find's -exec runs once and bound a check's
# depth and words, they measure 5,148,366 bytes, 366 over the old
# budget. 5,634 bytes to spare.
# 5,233 KB (30 Dec 2026): convert puppet's cron, host, yumrepo,
# apt::source and vcsrepo resources (#541, PR 8 of its design), with the
# scans' fixes, which leave a Forge type for review when any file read,
# a class one includes, or a module on the modulepath may define it, or
# a class is left for review, and share the Chef converter's signed-URL
# check, grow the converters from 5,148,977 to 5,229,647 bytes locally
# on main at cd284a18, mostly their reasons and notes; the rest goes
# from 3,403,199 to 3,406,662. 3,353 bytes to spare.
# 5,281 KB (30 Dec 2026): convert puppet -class's automatic parameter
# lookup and lookup() from the control repo's Hiera (#541, part of PR 9
# of its design), which checks the step each value a host may get makes,
# with the scan's fixes for ~, dotted keys, linked data directories and
# the attributes a per-host value may fill, grow the converters from
# 5,229,647 to 5,277,762 bytes locally on main at baa27eec, mostly their
# reasons. 3,238 bytes to spare.
# 5,316 KB (30 Dec 2026): convert puppet's user and group resources
# (#541, PR 7 of its design), with the check that refuses a catalog as
# Puppet does for two resources of a type it converts, or two defined
# type instances, by one key, and a user's comment and shell read per
# host, grow the converters from 5,277,762 to 5,310,987 bytes locally on
# main at 88e66f87. 5,013 bytes to spare.
# 5,326 KB (30 Dec 2026): convert ansible carrying a play's become_method
# su, and doas with a become password, to the ssh block, and reviewing a
# task's own method (#1961), grow the converters from 5,311,098 to
# 5,320,729 bytes locally on main at a665790d, mostly the reasons. 5,271
# bytes to spare.
# 5,177 KB (30 Dec 2026): convert puppet's refresh events, to handlers
# and flushes, refreshonly execs to command handlers (#541, PR 6 of its
# design), grow the converters from 5,148,977 bytes on main at cd284a18
# to 5,171,741 locally, 22,764 more. Its scan's fixes, which leave a
# refreshed resource that refreshes another for review, put it at
# 5,176,058. 942 bytes to spare.
# 5,181 KB (30 Dec 2026): the rescan's fixes, which pass a refresh on
# only through the types OpenVox passed one through, put the converters
# at 5,176,451 bytes locally, 549 under the old budget. 4,549 bytes to
# spare.
# 5,262 KB (30 Dec 2026): rebased onto main at baa27eec, whose
# converters measure 5,229,647 bytes, PR 6's refresh events, with both
# scans' fixes and cron, host, yumrepo, apt::source and vcsrepo placed in
# its pass-on rule as passes.openvox.json records, put them at 5,257,521,
# 27,874 more. 4,479 bytes to spare.
# 5,313 KB (30 Dec 2026): rebased onto main at 88e66f87, whose
# converters measure 5,277,762 bytes, PR 6's refresh events, with its
# scans' fixes and pass-on rule, put them at 5,307,902, 30,140 more.
# 5,098 bytes to spare.
# 5,344 KB (30 Dec 2026): rebased onto main at a665790d, whose
# converters measure 5,311,098 bytes, PR 6's refresh events, with its
# scans' fixes and pass-on rule, put them at 5,338,689, 27,591 more.
# 5,311 bytes to spare.
# 5,346 KB (30 Dec 2026): the next scans' fixes, which find an exec by
# its title alone, let a title take a reference from another's name, and
# leave for review a reference Puppet may find by an alias, a file
# path's other spelling or a defined type's name, put them at 5,341,480
# bytes locally, 2,520 under the old budget. 4,520 bytes to spare.
# 5,356 KB (30 Dec 2026): rebased onto main at c565092b, whose
# converters measure 5,320,711 bytes, PR 6's refresh events, with all
# its scans' fixes, put them at 5,351,006, 30,295 more. 4,994 bytes to
# spare.
# 5,432 KB (30 Dec 2026): convert puppet's EPP templates (#541, PR 10 of
# its design), the EPP reader in convert/epp and the template step
# with its reasons, the fixes from its scans (recursion, data types, tag
# and comment ends, empty ifs, the templates' work budget), convert.Names,
# which names template values without trying every suffix, and the
# map a large hash's keys are read through, grow the converters from
# 5,351,006 to 5,426,485 bytes locally on main at f4f6a58d. 5,515 bytes
# to spare.
# 5,451 KB (30 Dec 2026): convert puppet's ERB templates (#541, PR 11 of
# its design), template() through the shared ERB reader with Ruby's own
# trim rules and @x, scope[] and scope.lookupvar read in a tag, grow the
# converters from 5,427,095 to 5,445,953 bytes locally on main at
# c764c8d8; the rest goes from 3,476,765 to 3,478,225. 5,047 bytes to
# spare.
# 5,457 KB (31 Dec 2026): #2505 set 5,451 KB from 5,445,953 bytes on
# c764c8d8, but #2506 (+1,248), #2507 (+476) and #2077 (+2,070) merged
# first and #2505 itself landed at +21,102 on its final base, putting the
# converters at 5,451,991 bytes locally on main at df6e64d3, 991 over.
# 5,009 bytes to spare.
# 5,511 KB (30 Dec 2026): convert puppet's facts (#541, PR 9): -facts,
# which settles fact reads, tests and Hiera's fact levels per host, tests
# on facts made a step's when, and the fixes from its scans, the last
# sorting the catalog again for each set of branches a host may take,
# grow the converters from 5,452,601 to 5,505,168 bytes locally on main
# at 4d943cb6. 5,832 bytes to spare.
# 5,554 KB (30 Dec 2026): convert puppet's resource defaults and params
# classes (#541, PR 9b): defaults within a class and its defined types'
# instances, default: bodies and inherits, with those reached by dynamic
# scope, or that code left for review, a template or a function call it
# can't read may bring, kept for review, and the fixes from its scans,
# grow the converters from 5,509,779 to 5,548,075 bytes locally on main
# at ebd0dfbb. 5,925 bytes to spare.
# 5,659 KB (30 Dec 2026): convert puppet of a whole control repo (#541,
# PR 12): the main manifest's node definitions matched as Puppet matches
# a certname, an OpenBolt inventory read and merged as OpenBolt merges
# it, one circuit per list of classes, and one conn3x_host data source
# for them all, with the fixes from its scans, grow the converters from
# 5,550,699 to 5,653,386 bytes locally on main at 3aea29b4. 5,614 bytes
# to spare.
# 5,683 KB (31 Dec 2026): convert puppet's each (#541, PR 13): the reader
# takes each with its lambda, and the converter runs it once for each
# item of a list or hash it settles, in a scope of its own, as OpenVox
# does, growing the converters to 5,677,187 bytes locally on PR 12's
# branch at b2851d03. 5,813 bytes to spare.
# 5,688 KB (31 Dec 2026): the fixes from PR 13's scan, which give a
# lambda a scope of its own, keep a secret list's mark on its items,
# send a hash from Hiera or facts to review and charge lambdas their
# work, grow the converters to 5,682,750 bytes. 5,250 bytes to spare.
# 5,712 KB (31 Dec 2026): convert puppet's classes from Hiera (#541,
# PR 13 part b): lookup(...).include, hiera_include and each over a
# lookup give each node the classes its Hiera levels give its certname
# and facts, merged first, unique or deep as OpenVox merges them, growing
# the converters to 5,706,539 bytes locally on PR 13's branch at
# 88823979. 5,461 bytes to spare.
# 5,717 KB (31 Dec 2026): the fixes from PR 13 part b's scan: deep and
# hash merges as OpenVox folds them, dotted keys, nested lists, the
# data type and default checks and a flat datadir's common.yaml, growing
# the converters to 5,711,661 bytes. 5,339 bytes to spare.
# 5,749 KB (31 Dec 2026): interpolation in Hiera values (#541, PR 13
# part c), filled once as Puppet fills it, at convert time where every
# host gets the same and for each host with -facts, with its work
# bounded, grows the converters from 5,711,677 bytes at a18fda14, PR
# 13b's head, to 5,746,464 bytes locally on PR 13c's branch. 2,536 bytes
# to spare.
# 5,772 KB (31 Dec 2026): mapped_paths (#541, PR 13 part d), a list
# fact's one layer for each item in host data, -class lookups and
# classification, with the fixes from its scan, grows the converters
# from 5,746,464 bytes at 1d493e72, PR 13c's head, to 5,766,453 bytes
# locally on PR 13d's branch. 5,547 bytes to spare.
# 5,784 KB (31 Dec 2026): keys a Hiera level the converter can't fill
# sets are flagged where the host data gives a host on it another value
# (#2527), with the run's reads of those levels bounded and memoized,
# growing the converters from 5,766,453 bytes on main to 5,778,994
# bytes locally. 5,006 bytes to spare.
# 5,799 KB (31 Dec 2026): telling a puppet template that may declare a
# class from one that can't (#2517), with an allow-list for ERB, so a
# plain one the converter can't render leaves only its own file for
# review, grows the converters to 5,793,896 bytes locally on the fix's
# branch over #2527 on main. 5,104 bytes to spare.
# 5,808 KB (31 Dec 2026): a first_found candidate no file has is skipped,
# as Ansible skips it, and one found where first_found looks outside vars/
# goes to review, the playbook's and the calling roles' places too
# (#2275), growing the converters from 5,797,233 bytes on main at
# d870384d to 5,803,446 bytes locally. 4,554 bytes to spare.
# 5,817 KB (31 Dec 2026): first_found's search looks through the repo's
# os.Root, so a link out on the way, at roles_path, a globbed vars/ or the
# role's own vars/, sends the include to review instead of being followed
# (#2545), growing the converters to 5,812,448 bytes locally on the
# fix's branch over e2fdb5b5 on main. 4,552 bytes to spare.
# 5,824 KB (31 Dec 2026): first_found lists each place it looks in once
# per play, through the same root, and answers every name from that, and
# a role's main and entry files and the role itself are looked for
# through the root too (#2547), growing the converters from 5,812,448
# bytes on main at d56fdda4 to 5,820,254 bytes locally. 3,746 bytes to
# spare.
# 5,832 KB (31 Dec 2026): the last stats that followed a link out of
# the repo, a role's tasks/ and meta/argument_specs.yml, group_vars, a
# module's src, vars_files, import_playbook and import_tasks, go through
# its root, and first_found matches each part of a name as it matches a
# single name (#2549), growing the converters from 5,820,254 bytes on
# main at a3dbb976 to 5,827,675 bytes locally. 4,325 bytes to spare.
# 5,838 KB (1 Jan 2027): SecretValue reads a one-line .netrc entry, and
# convert.CommandURLSecret checks each URL in a Salt command, git name
# and state ID, and a chef command and resource name, for a secret in its
# query (#2555), growing the converters from 5,830,536 bytes on main at
# 5993ec34 to 5,833,146 bytes locally. 4,854 bytes to spare.
# 5,843 KB (1 Jan 2027): convert chef takes cron_d's mode when it's 0600
# or 0644, the two a cron step writes, where it left any mode for review
# (#2068), growing the converters from 5,836,408 bytes on main at
# e0ba7fd4 to 5,838,047 bytes locally. 4,953 bytes to spare.
# 5,851 KB (1 Jan 2027): convert chef sends both resources to review when
# a cron, repository or git step shares a path with another, unless
# their platform branches exclude each other, read by evaluating each
# when for each os_id, and a relative path counts against a gpgkey path
# only when it could name it (#2068), growing the converters from
# 5,838,047 bytes on main at 83431494 to 5,845,908 bytes locally. 5,092
# bytes to spare.
# 5,861 KB (1 Jan 2027): #2562, #2564 and #2565 each fit the 5,851 KB
# budget on their own base, but merged together main measures 5,851,823
# bytes, 823 over. 5,861 KB leaves about 9 KB to spare.
converter_budget=5861000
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
# 3,154 KB: room for building one locale with localedef instead of a
# full locale-gen (#2272), about 1 KB, and 5 KB to spare. Main had
# already used the 3,148 KB to the last kilobyte by 6b27c95c.
# 3,167 KB: room for selinux_permissive (#1976), about 12 KB, and 5 KB
# to spare. The rest was 3,150 KB on main at ef3e4302 and 3,162 KB with
# it; the converters stayed at 3,850 KB.
# 3,205 KB: room for pipx (#1978), about 37 KB, and 5 KB to spare. The
# rest was 3,163 KB on main at 896acfe3 and 3,200 KB with it; the
# converters stayed at 3,850 KB.
# 3,218 KB: room for the pipx follow-ups (#2298), about 11 KB, and 5 KB
# to spare. The rest was 3,202 KB on main at 0d2f9122 and 3,213 KB with
# them; the converters were 3,849 KB with them.
# 3,224 KB: room for the fixed root PATH under become, under 1 KB, and 5
# KB to spare. The rest was 3,219 KB with it on main at 83ee528b, just
# over the old budget; the converters stayed at 3,850 KB.
# 3,271 KB: room for ios_user (#1172), with its lockout guards, masked
# IOS errors and pubkey-chain handling, and 5 KB to spare.
# The rest was 3,266 KB with it, rebased onto main at 8c108a80.
# 3,276 KB: room for crash-safe local state (#2346), with its sidecar
# write, recovery and trust checks, and 5 KB to spare. The rest was
# 3,270 KB at 4dfa9393 and just over 3,271 KB once refused copies were
# kept; the converters were 3,852 KB.
# 3,153 KB: the #2220 fixes from its second rescan put the rest at
# 3,148 KB, from 3,147 KB at da8e3ee2, over its budget by under 1 KB;
# 5 KB to spare.
# 3,158 KB: the rest reached 3,153 KB with the fifth rescan's fixes, at
# its budget; 5 KB to spare.
# 3,303 KB: #2220's rescan 39 embeds a table of every module Ansible can
# load, about 12,000 from ansible-core and the collections, with the
# arguments each hides, as 183 KB of compact text. The measure puts
# 139 KB of it on the rest, which went from 3,156 KB at 535f733c to
# 3,298 KB; 5 KB to spare.
# 3,329 KB: rescan 40's table also lists each collection's arguments and
# which modules hide a suboption's, 208 KB in all, which put the rest at
# 3,324 KB; 5 KB to spare.
# 3,354 KB: rescan 41's table adds the environment variables no_log
# arguments fall back to and the names ansible-core routes to collections
# that aren't installed, 230 KB in all, which put the rest at 3,349 KB;
# 5 KB to spare.
# 3,368 KB: rescan 43's fixes, rebased onto main at 6bc3e05f, whose
# rest budget was 3,154 KB, put the rest at 3,363 KB; 5 KB to spare.
# 3,377 KB: rescan 44's one secret gate put the rest at 3,372 KB; 5 KB
# to spare.
# 3,385 KB: rescan 45's gate put the rest at 3,380 KB; 5 KB to spare.
# 3,386 KB: rescan 46's fixes put the rest at 3,381 KB; 5 KB to spare.
# 3,391 KB: rescan 47's fixes put the rest at just over 3,386 KB; 5 KB
# to spare.
# 3,169 KB: with about 222 KB now counted as the converters' (see
# converter_budget), the rest is 3,164 KB, from just over 3,386 KB at
# c088e1f1; 5 KB to spare.
# 3,273 KB: rebased onto main at 121d7804, whose rest budget was 3,205
# KB, with rescan 49's fixes, the rest is 3,268 KB, from 3,166 KB before
# the rebase: main's selinux_permissive and pipx, about 49 KB, and about
# 50 KB the measure now counts as the rest's where it counted it as the
# converters'. The two together grew 52 KB, main's 49 and 3 of the
# fixes'. 5 KB to spare.
# 3,293 KB: rebased onto main at b7855be5, whose rest budget was 3,218
# KB after the pipx follow-ups (#2298, about 11 KB), with rescan 50's
# fixes the rest is 3,288 KB, from 3,268 KB: about 15 KB of main's and
# 5 KB of the fixes'. 5 KB to spare.
# 3,304 KB: rebased onto main at f14bbb33 (#2306, #2308) with rescan
# 51's fixes, the rest is 3,299 KB, from 3,288 KB; 5 KB to spare.
# 3,308 KB: the same commit puts the rest at 3,303 KB; 5 KB to spare.
# 3,317 KB: rebased onto main at 2fed34f6, whose rest budget was 3,224
# KB after the fixed root PATH (#2312), with rescan 52's fixes the rest
# is 3,312 KB; 5 KB to spare.
# 3,318 KB: the same fixes put the rest at 3,313 KB; 5 KB to spare.
# 3,292 KB: the same commit puts the rest at 3,287 KB, down from 3,313
# KB; 5 KB to spare.
# 3,293 KB: the same fixes put the rest at 3,288 KB; 5 KB to spare.
# 3,387 KB: CI's build puts the rest at 3,382 KB once the value shape
# check moves the embedded table out of the converters, which locally
# measure 3,319 KB; 5 KB to spare.
# 3,406 KB: rebased onto a4263828, the rest measures 3,401 KB; 5 KB to
# spare.
# 3,437 KB: rebased onto 8c108a80 with rescan 57's fixes, the rest
# measures 3,432 KB locally and 3,428 KB in CI; 5 KB to spare.
# 3,303 KB: the same build puts the rest at 3,298 KB, the table out of
# it; 5 KB to spare.
# 3,304 KB: the same build puts the rest at 3,299 KB; 5 KB to spare.
# 3,305 KB: the same build puts the rest at 3,300 KB; 5 KB to spare.
# 3,309 KB: the same build puts the rest at 3,304 KB; 5 KB to spare.
# 3,326 KB: the same build puts the rest at 3,316 KB here and 3,321 KB
# in CI, as the table moves between the two; 5 KB to spare.
# 3,331 KB: with #2364 merged on top of #2261, main's CI build measures
# the rest at 3,326 KB; 5 KB to spare.
# 3,353 KB: room for locale_gen (#1979), rebased onto 6f925c03, which
# measures the rest at 3,348 KB; 5 KB to spare.
# 3,386 KB: with #2371, CI's build puts the rest at 3,381 KB and the
# converters at 4,571 KB (locally 3,348 and 4,604), as the table moves
# between the two; 5 KB to spare.
# 3,392 KB (29 Dec 2026): convert puppet -class (#541) grows the rest
# from 3,366,968 to 3,388,287 bytes locally on main at f2f3b444, 21,319
# more: mostly the Puppet reader's and converter's type descriptors,
# which the rest always owns, and the command's help. 3,713 bytes to
# spare.
# 3,393 KB (29 Dec 2026): the fixes from #2469's rescan grow the rest from
# 3,388,792 to 3,389,654 bytes locally, 2,346 bytes under the old budget.
# 3,346 bytes to spare.
# 3,398 KB (29 Dec 2026): the same PR grows the rest from 3,391,716 to
# 3,393,394 bytes locally on main at bcc9f4b0, mostly the command's help,
# 394 bytes over the old budget. 4,606 bytes to spare.
# 3,405 KB (30 Dec 2026): the follow-ups to convert puppet's file
# resources (#2484) fold output names with golang.org/x/text's cases and
# norm, so files that differ only by case or Unicode form, which macOS
# makes one, are refused before any is written. That grows the rest from
# 3,392,584 to 3,399,510 bytes locally, mostly cases' folding tables.
# 5,490 bytes to spare.
# 3,408 KB (30 Dec 2026): rebased onto main at cab508e7, whose rest
# measures 3,399,510 bytes, #2483's exec converter puts it at 3,403,136,
# mostly its help and the converter's type descriptors. 4,864 bytes to
# spare.
# 3,420 KB (30 Dec 2026): convert puppet -class's Hiera lookup (#541,
# part of PR 9), with the scan's fixes, mostly its help, grows the rest
# from 3,406,662 to 3,415,543 bytes locally on main at baa27eec. 4,457
# bytes to spare.
# 3,452 KB (30 Dec 2026): become through su, and doas with a password,
# on a terminal (#1961), with its prompt checks, its refusals and the ssh
# block's help, grows the rest from 3,414,476 to 3,446,281 bytes locally
# on main at a665790d: about 21 KB of named symbols, mostly runTerminal
# and its helpers, and their function tables and strings. 5,719 bytes to
# spare.
# 3,461 KB (30 Dec 2026): the security scan's fixes to the same, nonces
# typed over the terminal instead of put in a command line, an end marker
# that must sit at its own stdout length, refusals shared by every Become
# on a host and recorded whatever ends a run once the password is sent,
# and doas persist records deleted before the command, grow the rest from
# 3,446,281 to 3,455,121 bytes locally on main at a665790d. 5,879 bytes
# to spare.
# 3,414 KB (30 Dec 2026): the same PR grows the rest from 3,403,199
# bytes on main at cd284a18 to 3,409,200 locally, mostly the command's
# help, its scan's fixes to 3,409,471, and the rescan's to 3,409,559.
# 4,441 bytes to spare.
# 3,418 KB (30 Dec 2026): rebased onto main at baa27eec, whose rest
# measures 3,406,662 bytes, the same PR puts it at 3,413,074, 6,412 more,
# mostly the command's help. 4,926 bytes to spare.
# 3,424 KB (30 Dec 2026): rebased onto main at 88e66f87, whose rest
# measures 3,415,543 bytes, the same PR puts it at 3,419,402, 3,859 more,
# mostly the command's help. 4,598 bytes to spare.
# 3,426 KB (30 Dec 2026): rebased onto main at a665790d, whose rest
# measures 3,414,476 bytes, the same PR puts it at 3,420,871, 6,395 more,
# mostly the command's help, and the next scans' fixes at 3,420,948.
# 5,052 bytes to spare.
# 3,467 KB (30 Dec 2026): rebased onto main at c565092b, whose rest
# measures 3,455,418 bytes, the same PR puts it at 3,461,969, 6,551 more,
# mostly the command's help. 5,031 bytes to spare.
# 3,482 KB (30 Dec 2026): the same EPP templates (#541, PR 10), mostly
# the command's help for them and the type descriptors of convert.Names
# and the hash key map, grow the rest from 3,461,969 to 3,476,790 bytes
# locally on main at f4f6a58d. 5,210 bytes to spare.
# 3,489 KB (30 Dec 2026): the same facts (#541, PR 9), mostly the
# command's help for -facts and branches on facts, grow the rest from
# 3,479,547 to 3,484,147 bytes locally on main at 4d943cb6. 4,853 bytes
# to spare.
# 3,496 KB (30 Dec 2026): the same resource defaults and params classes
# (#541, PR 9b), mostly the command's help for them, grow the rest from
# 3,484,171 to 3,491,839 bytes locally on main at ebd0dfbb. 4,161
# bytes to spare.
# 3,509 KB (30 Dec 2026): convert puppet of a whole control repo (#541,
# PR 12), mostly the command's help for it and -inventory, grows the
# rest from 3,491,863 to 3,503,275 bytes locally on main at 3aea29b4.
# 5,725 bytes to spare.
# 3,515 KB (31 Dec 2026): interpolation in Hiera values (#541, PR 13
# part c), mostly the command's help for it and the generic code its
# sorts and filters instantiate, grows the rest from 3,506,838 bytes at
# a18fda14, PR 13b's head, to 3,512,685 bytes locally on PR 13c's
# branch. 2,315 bytes to spare.
# 3,519 KB (31 Dec 2026): mapped_paths (#541, PR 13 part d), the
# command's help for it and hostdata's empty lists and . and .., grows
# the rest from 3,512,685 bytes at 1d493e72, PR 13c's head, to
# 3,515,040 bytes locally on PR 13d's branch. 3,960 bytes to spare.
# 3,525 KB (31 Dec 2026): the same first_found listing (#2547) grows the
# rest from 3,518,458 bytes on main at d56fdda4 to 3,520,744 bytes
# locally. 4,256 bytes to spare.
rest_budget=3525000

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

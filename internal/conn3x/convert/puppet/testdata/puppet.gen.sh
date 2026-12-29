#!/bin/sh
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Records what OpenVox does with the fixtures, for the tests to hold the
# converter to. Run from this directory, with openvox-agent installed:
#
#   sh puppet.gen.sh hiera > hiera.openvox.json
#   sh puppet.gen.sh order > order.openvox.json
#   sh puppet.gen.sh parse > parse.openvox.json
#
# hiera: for each node with facts in hiera/facts, every key below as
# puppet lookup gives it from the control repo hiera/, with lookup_options
# applied; a key it doesn't find is left out. The node is named with
# --certname, not --node: with --node and no certificate, OpenVox 9.5.0
# leaves trusted.certname empty.
#
# order: for each class of the fixture module order/, the resources puppet
# apply evaluates, in the order it evaluates them, read from --evaltrace;
# the ones it skips for a failed dependency; and, when it refuses the
# catalog for a dependency cycle, the first cycle it names. It applies them for
# real, so run it in a container: order::auto adds users and groups.
#
# parse: for each manifest in parse/, whether puppet parser validate takes
# it, or the line it refuses it at and why.
set -eu
puppet=${PUPPET:-/opt/puppetlabs/bin/puppet}
missing=__conn3x_not_found__

case "${1:-}" in
hiera)
	keys="ntp::servers ntp::iburst ntp::service_name
		profile::base::packages profile::base::users profile::base::sysctl
		profile::base::motd profile::base::port profile::base::ratio profile::base::enabled
		profile::base::nothing profile::base::timezone profile::base::json_only profile::base::limits
		profile::base::root_password profile::base::db_url profile::base::banner profile::base::release_note
		apache::modules apache::mpm nohiera::enabled"
	printf '{'
	nsep=''
	for f in hiera/facts/*.json; do
		node=$(basename "$f" .json)
		printf '%s\n  "%s": {' "$nsep" "$node"
		nsep=','
		ksep=''
		for key in $keys; do
			v=$("$puppet" lookup --environmentpath "$PWD" --environment hiera \
				--certname "$node" --facts "$f" --render-as json --default "$missing" "$key")
			[ "$v" = "\"$missing\"" ] && continue
			printf '%s\n    "%s": %s' "$ksep" "$key" "$v"
			ksep=','
		done
		printf '\n  }'
	done
	printf '\n}\n'
	;;
order)
	types='Notify\|Exec\|File\|User\|Group'
	list() {
		printf '%s' "$1" | sed 's/.*/"&"/' | paste -sd, -
	}
	printf '{'
	csep=''
	for class in basic arrows includes contain defines defines_late auto failure cycle selfreq selfempty cyca; do
		out=$("$puppet" apply --environmentpath "$PWD" --environment order --color=false \
			--verbose --evaltrace -e "include order::$class" 2>&1) || true
		printf '%s\n  "order::%s": {' "$csep" "$class"
		csep=','
		cycle=$(printf '%s\n' "$out" | sed -n 's/^(\([^)]* => [^)]*\))\\n.*/\1/p')
		if [ -n "$cycle" ]; then
			printf '"cycle": "%s"}' "$cycle"
			continue
		fi
		order=$(printf '%s\n' "$out" | sed -n "s#^Info: .*/\(\($types\)\[.*\]\): Starting to evaluate the resource.*#\1#p")
		skipped=$(printf '%s\n' "$out" | sed -n "s#^Warning: .*/\(\($types\)\[.*\]\): Skipping because of failed dependencies#\1#p")
		printf '"order": [%s]' "$(list "$order")"
		[ -n "$skipped" ] && printf ', "skipped": [%s]' "$(list "$skipped")"
		printf '}'
	done
	printf '\n}\n'
	;;
parse)
	printf '{'
	sep=''
	for f in parse/*.pp; do
		if out=$("$puppet" parser validate --color=false "$f" 2>&1); then
			v='"valid"'
		else
			v=$(printf '%s\n' "$out" | sed -n 's/^Error: Could not parse for environment [a-z]*: \(.*\) (file: [^,]*, line: \([0-9]*\), column: [0-9]*)$/{"line": \2, "error": "\1"}/p' | head -1)
		fi
		printf '%s\n  "%s": %s' "$sep" "$(basename "$f")" "$v"
		sep=','
	done
	printf '\n}\n'
	;;
*)
	echo "usage: sh puppet.gen.sh hiera|order|parse" >&2
	exit 2
	;;
esac

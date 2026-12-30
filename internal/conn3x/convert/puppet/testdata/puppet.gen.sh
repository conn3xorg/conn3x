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
#   sh puppet.gen.sh written > written.openvox.json
#   sh puppet.gen.sh guards > guards.openvox.json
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
# written: for each class of the fixture module written/, applied alone
# with /srv/conn3x-fixture removed first and then set up as below, whether
# the run succeeded and what it left under /srv/conn3x-fixture, as
# ../../chef/testdata/written.rb writes it, run with OpenVox's own Ruby.
# Some fail on purpose, to show what Puppet refuses. Like order, it
# changes the host, so run it in a container.
#
# guards: for each class of the fixture module guards/, applied alone from
# / as the agent's service runs, with /srv/conn3x-fixture made afresh
# with an empty log and a directory there/, whether the run succeeded and
# the lines its execs, and the guards of some, wrote to the log, in order. Like order, it changes
# the host, so run it in a container.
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
written)
	fixture=/srv/conn3x-fixture
	printf '{'
	sep=''
	for class in basic missing_parent file_missing_parent link_over_file link_over_dir keep_mode keep_mode_dir absent_dir absent_link; do
		rm -rf "$fixture"
		# What each class finds there; TestWrittenMatchesOpenVox starts from the same.
		case $class in
		link_over_file) mkdir "$fixture" && printf 'a regular file\n' > "$fixture/link" ;;
		link_over_dir) mkdir -p "$fixture/link" ;;
		keep_mode) mkdir "$fixture" && printf 'old\n' > "$fixture/f" && chmod 0600 "$fixture/f" ;;
		keep_mode_dir | absent_dir) mkdir -p "$fixture/f" && chmod 0700 "$fixture/f" ;;
		absent_link) mkdir "$fixture" && ln -s /etc/hostname "$fixture/f" ;;
		esac
		ok=ok
		"$puppet" apply --environmentpath "$PWD" --environment written --color=false \
			--detailed-exitcodes -e "include written::$class" > /dev/null 2>&1 || case $? in 2) ;; *) ok=failed ;; esac
		printf '%s\n  "written::%s": %s' "$sep" "$class" "$("${puppet%/bin/*}/puppet/bin/ruby" ../../chef/testdata/written.rb "$fixture" "$ok")"
		sep=','
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
guards)
	fixture=/srv/conn3x-fixture
	here=$PWD
	printf '{'
	sep=''
	for class in table order run tries home missing unqualified unqualified_guard builtin; do
		rm -rf "$fixture"
		mkdir -p "$fixture/there"
		chmod 1777 "$fixture"
		: > "$fixture/log"
		chmod 0666 "$fixture/log"
		ok=true
		(cd / && "$puppet" apply --environmentpath "$here" --environment guards --color=false \
			--detailed-exitcodes -e "include guards::$class") > /dev/null 2>&1 || case $? in 2) ;; *) ok=false ;; esac
		printf '%s\n  "guards::%s": {"ok": %s, "log": [%s]}' "$sep" "$class" "$ok" "$(sed 's/.*/"&"/' "$fixture/log" | paste -sd, -)"
		sep=','
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
*)
	echo "usage: sh puppet.gen.sh hiera|order|parse|written|guards" >&2
	exit 2
	;;
esac

#!/bin/sh
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Records what OpenVox does with the fixtures, for the tests to hold the
# converter to. Run from this directory, with openvox-agent installed:
#
#   sh puppet.gen.sh hiera > hiera.openvox.json
#
# hiera: for each node with facts in hiera/facts, every key below as
# puppet lookup gives it from the control repo hiera/, with lookup_options
# applied; a key it doesn't find is left out. The node is named with
# --certname, not --node: with --node and no certificate, OpenVox 9.5.0
# leaves trusted.certname empty.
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
*)
	echo "usage: sh puppet.gen.sh hiera" >&2
	exit 2
	;;
esac

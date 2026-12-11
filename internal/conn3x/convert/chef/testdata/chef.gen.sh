#!/bin/sh
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Records what Cinc Client does with the fixture cookbooks, for the tests
# to hold the converter to. Run from this directory, as root on a
# throwaway host, with Cinc installed and the package lists fresh:
#
#   sh chef.gen.sh order > order.cinc.json
#
# order: for each recipe below, each resource of a cinc-client run of it
# alone, in the order Cinc converged it, with its actions.
set -eu
cinc=${CINC:-/opt/cinc/bin/cinc-client}

case "${1:-}" in
order)
	printf '{'
	sep=''
	for recipe in order::default order::tools helper::default; do
		dir=$(mktemp -d)
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json \
			"$cinc" --local-mode --config client.rb --override-runlist "recipe[$recipe]" --log_level error > "$dir/log" 2>&1 ||
			{ cat "$dir/log" >&2; exit 1; }
		printf '%s\n  "%s": %s' "$sep" "$recipe" "$(cat "$dir/order.json")"
		sep=','
		rm -rf "$dir"
	done
	printf '\n}\n'
	;;
*)
	echo "usage: sh chef.gen.sh order" >&2
	exit 2
	;;
esac

#!/bin/sh
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Records what Cinc Client does with the fixture cookbooks, for the tests
# to hold the converter to. Run from this directory, as root on a
# throwaway host, with Cinc installed and the package lists fresh:
#
#   sh chef.gen.sh order > order.cinc.json
#   sh chef.gen.sh layout > layout.cinc.json
#   sh chef.gen.sh written > written.cinc.json
#
# order: for each recipe below, each resource of a cinc-client run of it
# alone, in the order Cinc converged it, with its actions.
#
# layout: the same, for cookbooks laid out in ways the converter refuses
# the whole run for, to show what Cinc runs from them: a recipe.rb at the
# top, an attributes.rb at the top, attribute files in a subdirectory of
# attributes/, and recipes in a subdirectory of recipes/.
#
# written: for each recipe of the written cookbook, run alone with
# /srv/conn3x-fixture removed first, whether the run succeeded and what it
# left under /srv/conn3x-fixture, as written.rb writes it. Some of them
# fail on purpose, to show what Chef refuses. The default recipe
# downloads this repository's LICENSE at a fixed commit.
set -eu
cinc=${CINC:-/opt/cinc/bin/cinc-client}

case "${1:-}" in
order | layout)
	recipes="order::default order::tools helper::default"
	[ "$1" = layout ] && recipes="rootrecipe rootattrs nestedattrs nestedrecipes"
	printf '{'
	sep=''
	for recipe in $recipes; do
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
written)
	printf '{'
	sep=''
	for recipe in default missing_parent link_over_file link_delete_file keep_mode short_checksum short_checksum_wrong; do
		rm -rf /srv/conn3x-fixture
		dir=$(mktemp -d)
		ok=ok
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json \
			"$cinc" --local-mode --config client.rb --override-runlist "recipe[written::$recipe]" --log_level error > "$dir/log" 2>&1 || ok=failed
		printf '%s\n  "written::%s": %s' "$sep" "$recipe" "$("${cinc%/bin/*}/embedded/bin/ruby" written.rb /srv/conn3x-fixture "$ok")"
		sep=','
		rm -rf "$dir"
	done
	rm -rf /srv/conn3x-fixture
	printf '\n}\n'
	;;
*)
	echo "usage: sh chef.gen.sh order|layout|written" >&2
	exit 2
	;;
esac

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
#
# guards: for each recipe of the guards cookbook, run alone with
# /srv/conn3x-fixture made afresh, whether the run succeeded and the lines
# its commands appended to /srv/conn3x-fixture/log: which guard
# combinations ran, whether bash went on past a failing line and with
# which flags, which shell ran a plain string command, and who a command
# with user ran as.
#
#   sh chef.gen.sh guards > guards.cinc.json
#
# users: for each recipe of the users cookbook, run alone on a host with
# no c3x users or groups, whether the run succeeded and the users and
# groups it left, as users.rb writes them: which settles manage_home's
# default, and shows what a group resource does to members already there,
# and what :lock and :unlock do where they can't.
#
#   sh chef.gen.sh users > users.cinc.json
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
guards)
	printf '{'
	sep=''
	for recipe in default flags shell user; do
		rm -rf /srv/conn3x-fixture
		# Open to all, for the commands run as nobody.
		mkdir -m 1777 /srv/conn3x-fixture
		install -m 0666 /dev/null /srv/conn3x-fixture/log
		dir=$(mktemp -d)
		ok=ok
		# Chef hands a command run as another user its own HOME, which is
		# /github/home in CI's containers; set it so the record is the same
		# everywhere.
		HOME=/root CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json \
			"$cinc" --local-mode --config client.rb --override-runlist "recipe[guards::$recipe]" --log_level error > "$dir/log" 2>&1 || ok=failed
		printf '%s\n  "guards::%s": %s' "$sep" "$recipe" "$("${cinc%/bin/*}/embedded/bin/ruby" -rjson -e '
			log = File.exist?(ARGV[1]) ? File.readlines(ARGV[1], chomp: true) : []
			puts JSON.generate({ "ok" => ARGV[0] == "ok", "log" => log })' "$ok" /srv/conn3x-fixture/log)"
		sep=','
		rm -rf "$dir"
	done
	rm -rf /srv/conn3x-fixture
	printf '\n}\n'
	;;
users)
	# Every c3x user, its home among them, and every c3x group goes.
	clean() {
		getent passwd | cut -d: -f1 | grep '^c3x' | while read -r u; do userdel -r "$u" 2> /dev/null || userdel "$u"; done
		getent group | cut -d: -f1 | grep '^c3x' | while read -r g; do groupdel "$g"; done
		rm -rf /srv/c3xfull
	}
	printf '{'
	sep=''
	for recipe in default members lock_missing unlock_nopass; do
		clean
		if [ "$recipe" = members ]; then
			groupadd c3xpre
			useradd -M -G c3xpre c3xmember
		fi
		dir=$(mktemp -d)
		ok=ok
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json \
			"$cinc" --local-mode --config client.rb --override-runlist "recipe[users::$recipe]" --log_level error > "$dir/log" 2>&1 || ok=failed
		printf '%s\n  "users::%s": %s' "$sep" "$recipe" "$("${cinc%/bin/*}/embedded/bin/ruby" users.rb "$ok")"
		sep=','
		rm -rf "$dir"
	done
	clean
	printf '\n}\n'
	;;
*)
	echo "usage: sh chef.gen.sh order|layout|written|guards|users" >&2
	exit 2
	;;
esac

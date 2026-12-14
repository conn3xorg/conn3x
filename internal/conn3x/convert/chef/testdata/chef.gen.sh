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
#
# cron: for each recipe of the cron cookbook, run alone with no c3x jobs
# in root's or nobody's crontab or in /etc/cron.d, whether the run
# succeeded and the jobs it left, as jobs.rb writes them: the marker cron
# writes above a crontab line, and cron_d's file, mode and name. Needs
# cron (Debian) or cronie (Rocky Linux) installed.
#
# apt (Debian only): the apt recipe of the repos cookbook, as for cron,
# with what it left in sources.list.d and keyrings; then whether apt takes
# a repository step's deb822 file for the same source beside them.
#
# yum (Rocky Linux only): the yum recipe of the repos cookbook, with the
# .repo file it left; and the apt recipe, to show it leaves nothing there.
#
# checkout: for each recipe of the checkout cookbook, run alone with
# /srv/c3x removed, the checkouts it left of a repository made here with
# fixed names and dates, so its commits are the same everywhere. Needs
# git installed.
#
#   sh chef.gen.sh cron > cron.cinc.json
#   sh chef.gen.sh apt > apt.cinc.json
#   sh chef.gen.sh yum > yum.cinc.json
#   sh chef.gen.sh checkout > checkout.cinc.json
set -eu
cinc=${CINC:-/opt/cinc/bin/cinc-client}
ruby=${cinc%/bin/*}/embedded/bin/ruby

# run converges recipe[$1] alone and prints ok, or failed.
run() {
	dir=$(mktemp -d)
	ok=ok
	CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json \
		"$cinc" --local-mode --config client.rb --override-runlist "recipe[$1]" --log_level error > "$dir/log" 2>&1 || ok=failed
	rm -rf "$dir"
	echo "$ok"
}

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
cron)
	clean() {
		crontab -r -u root > /dev/null 2>&1 || true
		crontab -r -u nobody > /dev/null 2>&1 || true
		rm -f /etc/cron.d/c3x*
	}
	printf '{'
	sep=''
	for recipe in default dotted percent; do
		clean
		ok=$(run "cron::$recipe")
		printf '%s\n  "cron::%s": %s' "$sep" "$recipe" "$("$ruby" jobs.rb cron "$ok")"
		sep=','
	done
	clean
	printf '\n}\n'
	;;
apt)
	clean() { rm -f /etc/apt/sources.list.d/c3x* /etc/apt/keyrings/c3x* /etc/apt/keyrings/conn3x-c3x*; }
	clean
	ok=$(run repos::apt)
	# What a repository step writes for the same source, as the
	# repository module page has it.
	cp cookbooks/repos/files/default/c3x.asc /etc/apt/keyrings/conn3x-c3xrepo.asc
	printf '# Managed by Conn3x.\nTypes: deb\nURIs: https://c3x.invalid/debian\nSuites: trixie\nComponents: main contrib\nSigned-By: /etc/apt/keyrings/conn3x-c3xrepo.asc\n' > /etc/apt/sources.list.d/c3xrepo.sources
	conflict=$(apt-get -q update 2>&1 | grep '^E: ' | head -n 1 || true)
	rm -f /etc/apt/sources.list.d/c3xrepo.sources /etc/apt/keyrings/conn3x-c3xrepo.asc
	printf '{\n  "repos::apt": %s\n}\n' "$("$ruby" jobs.rb apt "$ok" "$conflict")"
	clean
	;;
yum)
	clean() { rm -f /etc/yum.repos.d/c3x* /etc/pki/rpm-gpg/c3x*; }
	printf '{'
	sep=''
	for recipe in apt yum; do
		clean
		ok=$(run "repos::$recipe")
		printf '%s\n  "repos::%s": %s' "$sep" "$recipe" "$("$ruby" jobs.rb yum "$ok")"
		sep=','
	done
	clean
	printf '\n}\n'
	;;
checkout)
	(
		rm -rf /srv/conn3x-git
		mkdir -p /srv/conn3x-git
		cd /srv/conn3x-git
		export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@conn3x.invalid GIT_AUTHOR_DATE=2026-01-01T00:00:00Z
		export GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=fixture@conn3x.invalid GIT_COMMITTER_DATE=2026-01-01T00:00:00Z
		git init -q -b main work
		cd work
		echo one > f
		git add f
		git commit -q -m one
		git tag v1
		echo two > f
		git commit -q -am two
		git checkout -q -b feature
		echo three > f
		git commit -q -am three
		git checkout -q main
		cd ..
		git clone -q --bare work src.git
		rm -rf work
	)
	printf '{'
	sep=''
	for recipe in default missing_parent; do
		rm -rf /srv/c3x
		ok=$(run "checkout::$recipe")
		printf '%s\n  "checkout::%s": %s' "$sep" "$recipe" "$("$ruby" jobs.rb checkout "$ok")"
		sep=','
	done
	rm -rf /srv/c3x /srv/conn3x-git
	printf '\n}\n'
	;;
*)
	echo "usage: sh chef.gen.sh order|layout|written|guards|users|cron|apt|yum|checkout" >&2
	exit 2
	;;
esac

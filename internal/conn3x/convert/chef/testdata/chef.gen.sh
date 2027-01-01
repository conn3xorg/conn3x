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
# fail on purpose, to show what Chef refuses. The default and
# short_checksum recipes download this repository's LICENSE from
# http://127.0.0.1:8341/LICENSE, which CI serves with python3 -m
# http.server; serve it there too when recording by hand.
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
# cron::clash, a cron_d and a file on one path, runs twice, recording
# also the lines of the resources each run changed.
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
#
# notify (on a host systemd runs, Rocky Linux 10 in CI): for each recipe
# of the notify cookbook, run alone with /srv/c3x-notify made afresh,
# whether the run succeeded, what logging systemd units and commands
# logged, and the lines of the resources that changed: which settles
# whether Chef runs a delayed notification queued twice once, in which
# order, after a failed resource, and what the systemd provider runs for
# :restart and :reload, with supports and without. Then the default
# recipe, applied seven times with the host changed before each apply,
# as TestConvertChefNotify applies it converted.
#
#   sh chef.gen.sh notify > notify.cinc.json
#
# attributes: the attrs cookbook's default recipe, which settles how
# attribute files load, how arrays merge across precedence levels, and
# Ohai's platform and platform_family, with conn3x_host's os_id: the
# node's merged c3x attributes, and the path, content and mode each file
# resource got. Its branches differ by platform, so each image has a
# record of its own, by os-release ID.
#
#   sh chef.gen.sh attributes > attributes.$(. /etc/os-release && echo "$ID").cinc.json
#
# templates: for each recipe of the templates cookbook, run alone with
# /srv/c3x-tmpl removed first, whether the run succeeded and each file it
# left there, with its mode and its bytes: which settles Chef 19's ERB
# engine and its trimming around tags, Ruby's truthiness and to_s, the
# source a template without one looks for, the mode of a new template,
# and that a template has no platform_family?.
#
#   sh chef.gen.sh templates > templates.cinc.json
#
# repo: the roles, environments and nodes beside cookbooks/ as a
# chef-repo, each case one run with /srv/c3x-repo made afresh: a node
# from nodes/ as itself, with its own run list, environment and normal
# attributes, or a run list with -E; whether the run succeeded and, if
# so, its environment, expanded roles and recipes, merged c3x
# attributes, and each file resource's path and content in converge
# order. That settles the order roles expand in, nested and repeated,
# env_run_lists, the precedence of role and environment attributes, -E
# against a node's chef_environment, and what a missing role or recipe,
# a role cycle and a version pin the tree lacks do; then env_run_lists'
# _default, a Ruby role's env_run_lists without one, run_list after it
# and with no arguments, a symbol in a Ruby role's attributes, a role
# listed twice, and environments/_default.json, which Chef never reads.
#
#   sh chef.gen.sh repo > repo.cinc.json
#
# bags: for each recipe below, run alone with /srv/c3x-bags made afresh,
# whether the run succeeded and each file it left there, by name, with
# its content. bags::default and bagattrs::default read plain data bag
# items from data_bags/ in recipes, templates' variables and attribute
# files; bags::probe records what data_bag_item and data_bag give, or
# the exception they raise, for an item, its keys, a list, a file named
# other than its id, an encrypted item with no secret, names with ../,
# and a missing bag or item; bags::missing reads a missing item.
#
#   sh chef.gen.sh bags > bags.cinc.json
#
# loops: for each recipe of the loops cookbook, run alone from a
# directory of its own with /srv/c3x-loops made afresh, whether the run
# succeeded, what its commands and guards logged, each resource in
# converge order, the lines of those that changed, the files left, and
# what Cinc said of ignore_failure: which settles when a :before
# notification runs against the resource's guards and changes, the shell,
# directory, order and timing of string guards on a file, what ignore_failure
# does, and the order, names and values of resources a loop makes.
#
#   sh chef.gen.sh loops > loops.cinc.json
#
# scope: for each recipe of the scope cookbook, run alone with
# /srv/c3x-scope made afresh, whether the run succeeded, each resource in
# converge order, the files left, and what Cinc said of a failure: which
# settles that resources the converter doesn't take, such as log and
# apt_update, converge in place between the others, that a resource name
# Chef doesn't have and a property the resource doesn't have each fail
# the run before anything converges, and that a resource Chef has for
# another platform only fails the run where it is. Then, from
# scope::resources, the names in Chef's recipe DSL that Chef finds a
# resource for on the host, each with its properties, which the
# converter's resources.txt holds, and those whose compile_time defaults
# to true, which its compileTime holds.
#
#   sh chef.gen.sh scope > scope.cinc.json
#
# policy: each lock in policyfiles/, laid out as chef export lays one out
# for a Chef Infra Server, in policies/, policy_groups/ and
# cookbook_artifacts/, each cookbook copied from the lock's source, and
# run with its policy_name and policy_group given as -j gives them, with
# /srv/c3x-policy made afresh: whether the run succeeded and, if so, its
# environment, roles and recipes, merged c3x attributes, and each file
# resource's path and content in converge order. That settles that the
# lock's run list runs as it is, a recipe listed twice once, a named run
# list with -n in its place, the precedence of the lock's attributes
# against the cookbook's, the policy group's key hoisted over them,
# node['policy_group'] and node['policy_name'] against a cookbook's,
# node['chef_environment'] under a policy, and
# what a role, a cookbook the lock doesn't hold, a named run list it
# doesn't have and -E do.
#
#   sh chef.gen.sh policy > policy.cinc.json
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
	[ "$1" = layout ] && recipes="rootrecipe rootattrs nestedattrs nestedrecipes::nested"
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
	for recipe in default dotted percent mode; do
		clean
		ok=$(run "cron::$recipe")
		printf '%s\n  "cron::%s": %s' "$sep" "$recipe" "$("$ruby" jobs.rb cron "$ok")"
		sep=','
	done
	# Twice, with the lines of the resources each run changed.
	clean
	ok=ok
	updated=''
	for _ in 1 2; do
		dir=$(mktemp -d)
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json CONN3X_CINC_UPDATED=$dir/updated.json \
			"$cinc" --local-mode --config client.rb --override-runlist "recipe[cron::clash]" --log_level error > "$dir/log" 2>&1 || ok=failed
		updated="$updated${updated:+,}$(cat "$dir/updated.json")"
		rm -rf "$dir"
	done
	printf ',\n  "cron::clash": %s' "$("$ruby" jobs.rb cron "$ok" "[$updated]")"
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
notify)
	d=/srv/c3x-notify
	# Each unit logs its starts, stops and reloads, but c3x-e, which can't
	# reload; systemctl, found first in PATH, logs what Chef asks of it.
	for n in c3x-a c3x-b c3x-c c3x-d c3x-e; do
		{
			echo '[Service]'
			echo "ExecStartPre=/bin/sh -c 'echo \"%N start\" >> $d/log'"
			echo 'ExecStart=/bin/sleep infinity'
			echo "ExecStopPost=/bin/sh -c 'echo \"%N stop\" >> $d/log'"
			[ $n = c3x-e ] || echo "ExecReload=/bin/sh -c 'echo \"%N reload\" >> $d/log'"
		} > /etc/systemd/system/$n.service
	done
	printf '#!/bin/sh\necho "systemctl $*" >> %s/systemctl\nexec /usr/bin/systemctl "$@"\n' $d > /usr/local/sbin/systemctl
	chmod 755 /usr/local/sbin/systemctl
	/usr/bin/systemctl daemon-reload
	fresh() {
		/usr/bin/systemctl stop c3x-a c3x-b c3x-c c3x-d c3x-e
		rm -rf $d
		mkdir -p $d
	}
	# record converges recipe[notify::$1] and prints whether it succeeded,
	# what the units and commands logged, the lines of the resources that
	# changed, and, with $2, what systemctl was asked.
	record() {
		: > $d/log
		: > $d/systemctl
		dir=$(mktemp -d)
		ok=ok
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json CONN3X_CINC_UPDATED=$dir/updated.json \
			"$cinc" --local-mode --config client.rb --override-runlist "recipe[notify::$1]" --log_level error > "$dir/log" 2>&1 || ok=failed
		"$ruby" -rjson -e '
			out = { "ok" => ARGV[0] == "ok", "log" => File.readlines(ARGV[1], chomp: true),
				"updated" => JSON.parse(File.read(ARGV[2])) }
			out["systemctl"] = File.readlines(ARGV[3], chomp: true) if ARGV[4] == "systemctl"
			print JSON.generate(out)' "$ok" $d/log "$dir/updated.json" $d/systemctl "${2:-}"
		rm -rf "$dir"
	}
	printf '{'
	for recipe in dedup order fail failing immediate queued twice subscribes; do
		fresh
		[ $recipe = order ] && printf '1\n' > $d/one
		printf '\n  "notify::%s": %s,' $recipe "$(record $recipe)"
	done
	fresh
	/usr/bin/systemctl start c3x-a c3x-b c3x-c
	printf '\n  "notify::systemd": %s,' "$(record systemd systemctl)"
	fresh
	/usr/bin/systemctl start c3x-e
	printf '\n  "notify::noreload": %s,' "$(record noreload systemctl)"
	# The default recipe, applied over and over, with the host changed
	# before each apply as TestConvertChefNotify changes it.
	fresh
	printf '\n  "notify::default": ['
	sep=''
	while read -r name change; do
		(cd $d && eval "$change")
		printf '%s\n    {"name": "%s", "run": %s}' "$sep" "$name" "$(record default)"
		sep=','
	done <<- 'EOF'
		first true
		again true
		drift for f in a.conf b.conf c.conf; do echo drifted > $f; done
		immediate echo drifted > b.conf && rm made
		stopped systemctl stop c3x-a && echo drifted > a.conf
		halt touch halt && rm made && echo drifted > a.conf
		go rm halt
	EOF
	printf '\n  ]\n}\n'
	fresh
	rm -rf $d /usr/local/sbin/systemctl /etc/systemd/system/c3x-?.service
	/usr/bin/systemctl daemon-reload
	;;
attributes)
	rm -rf /srv/c3x-attrs
	dir=$(mktemp -d)
	CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json CONN3X_CINC_ATTRS=$dir/attrs.json \
		"$cinc" --local-mode --config client.rb --override-runlist "recipe[attrs]" --log_level error > "$dir/log" 2>&1 ||
		{ cat "$dir/log" >&2; exit 1; }
	# conn3x_host's os_id, which the converter's fact table is keyed by.
	id=$(. /etc/os-release && echo "$ID")
	"$ruby" -rjson -e 'puts JSON.pretty_generate({ "os_id" => ARGV[1] }.merge(JSON.parse(File.read(ARGV[0]))))' "$dir/attrs.json" "$id"
	rm -rf "$dir" /srv/c3x-attrs
	;;
templates)
	printf '{'
	sep=''
	for recipe in default platform; do
		rm -rf /srv/c3x-tmpl
		ok=$(run "templates::$recipe")
		printf '%s\n  "templates::%s": %s' "$sep" "$recipe" "$("$ruby" -rjson -e '
			files = Dir.glob(File.join(ARGV[1], "*")).sort.map do |p|
				{ "path" => p, "mode" => format("%04o", File.stat(p).mode & 0o7777), "content" => File.read(p) }
			end
			print JSON.generate({ "ok" => ARGV[0] == "ok", "files" => files })' "$ok" /srv/c3x-tmpl)"
		sep=','
	done
	rm -rf /srv/c3x-tmpl
	printf '\n}\n'
	;;
repo)
	# role[envs] would match roles/ as a glob.
	set -f
	printf '{'
	sep=''
	# Each case is its name, then the node to run as, or -, then the
	# cinc-client arguments.
	while read -r name node args; do
		rm -rf /srv/c3x-repo
		mkdir /srv/c3x-repo
		dir=$(mktemp -d)
		mkdir "$dir/nodes"
		[ "$node" = - ] || { cp "nodes/$node.json" "$dir/nodes/"; args="-N $node $args"; }
		ok=ok
		# shellcheck disable=SC2086 # args is several arguments
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json CONN3X_CINC_RUN=$dir/run.json \
			"$cinc" --local-mode --config client.rb $args --log_level error > "$dir/log" 2>&1 || ok=failed
		printf '%s\n  "%s": %s' "$sep" "$name" "$("$ruby" -rjson -e '
			out = { "ok" => ARGV[0] == "ok" }
			out["run"] = JSON.parse(File.read(ARGV[1])) if ARGV[0] == "ok"
			print JSON.generate(out)' "$ok" "$dir/run.json")"
		sep=','
		rm -rf "$dir"
	done <<- 'EOF'
		web1 web1
		web2 web2
		db1 db1
		web1@staging web1 -E staging
		role[envs]@prod - -o role[envs] -E prod
		role[envs]@staging - -o role[envs] -E staging
		role[envs] - -o role[envs]
		role[cyc1] - -o role[cyc1]
		role[missing] - -o role[missing]
		recipe[repo::missing] - -o recipe[repo::missing]
		recipe[nosuch] - -o recipe[nosuch]
		recipe[repo::d]@pinned - -o recipe[repo::d] -E pinned
		recipe[repo::d]@nosuchenv - -o recipe[repo::d] -E nosuchenv
		role[envdef]@prod - -o role[envdef] -E prod
		role[envdef]@staging - -o role[envdef] -E staging
		role[norl] - -o role[norl]
		role[norlsym] - -o role[norlsym]
		role[bothdef] - -o role[bothdef]
		role[late] - -o role[late]
		role[late]@prod - -o role[late] -E prod
		role[symr] - -o role[symr]
		role[inner],role[again],role[inner] - -o role[inner],role[again],role[inner]
	EOF
	rm -rf /srv/c3x-repo
	printf '\n}\n'
	;;
bags)
	printf '{'
	sep=''
	for recipe in bags::default bagattrs::default bags::probe bags::missing; do
		rm -rf /srv/c3x-bags
		mkdir /srv/c3x-bags
		ok=$(run "$recipe")
		printf '%s\n  "%s": %s' "$sep" "$recipe" "$("$ruby" -rjson -e '
			files = Dir.children(ARGV[1]).sort.to_h { |f| [f, File.read(File.join(ARGV[1], f))] }
			print JSON.generate({ "ok" => ARGV[0] == "ok", "files" => files })' "$ok" /srv/c3x-bags)"
		sep=','
	done
	rm -rf /srv/c3x-bags
	printf '\n}\n'
	;;
loops)
	d=/srv/c3x-loops
	printf '{'
	sep=''
	for recipe in before guards ignore each; do
		rm -rf $d /srv/c3x-cwd
		mkdir $d /srv/c3x-cwd
		: > $d/log
		[ $recipe = before ] && printf 'same\n' > $d/same
		dir=$(mktemp -d)
		ok=ok
		# From a directory of its own, so the record shows whether a guard
		# runs where chef-client was started.
		(cd /srv/c3x-cwd && HOME=/root CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json CONN3X_CINC_UPDATED=$dir/updated.json \
			"$cinc" --local-mode --config "$OLDPWD/client.rb" --override-runlist "recipe[loops::$recipe]" --log_level warn > "$dir/log" 2>&1) || ok=failed
		printf '%s\n  "loops::%s": %s' "$sep" $recipe "$("$ruby" -rjson -e '
			files = Dir.children(ARGV[1]).reject { |f| f == "log" }.sort.to_h { |f| [f, File.read(File.join(ARGV[1], f))] }
			warn = File.readlines(ARGV[4], chomp: true).grep(/had an error|ignore_failure is set|Error executing action/).map { |l| l.sub(/^.*?(WARN|ERROR): /, "\\1: ").strip }
			print JSON.generate({ "ok" => ARGV[0] == "ok", "log" => File.readlines(File.join(ARGV[1], "log"), chomp: true),
				"resources" => JSON.parse(File.read(ARGV[2])), "updated" => JSON.parse(File.read(ARGV[3])), "files" => files, "said" => warn })' \
			"$ok" $d "$dir/order.json" "$dir/updated.json" "$dir/log")"
		sep=','
		rm -rf "$dir"
	done
	rm -rf $d /srv/c3x-cwd
	printf '\n}\n'
	;;
scope)
	d=/srv/c3x-scope
	printf '{'
	sep=''
	for recipe in default unknown property windows resources; do
		rm -rf $d
		mkdir $d
		dir=$(mktemp -d)
		ok=ok
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json \
			"$cinc" --local-mode --config client.rb --override-runlist "recipe[scope::$recipe]" --log_level warn > "$dir/log" 2>&1 || ok=failed
		printf '%s\n  "scope::%s": %s' "$sep" $recipe "$("$ruby" -rjson -e '
			files = Dir.children(ARGV[1]).sort.to_h { |f| [f, File.read(File.join(ARGV[1], f))] }
			said = File.readlines(ARGV[3], chomp: true).grep(/^NoMethodError|^undefined method|^ *Error executing action/).map(&:strip)
			res = File.exist?(ARGV[2]) ? JSON.parse(File.read(ARGV[2])) : nil
			print JSON.generate({ "ok" => ARGV[0] == "ok", "resources" => res, "files" => files, "said" => said })' \
			"$ok" $d "$dir/order.json" "$dir/log")"
		sep=','
		rm -rf "$dir"
	done
	rm -rf $d
	printf '\n}\n'
	;;
policy)
	printf '{'
	sep=''
	# Each case is its name, then the lock, the policy group and the
	# cinc-client arguments.
	while read -r name lock group args; do
		rm -rf /srv/c3x-policy
		mkdir /srv/c3x-policy
		dir=$(mktemp -d)
		"$ruby" -rjson -rfileutils -e '
			lock_file, group, dir = ARGV
			lock = JSON.parse(File.read(lock_file))
			FileUtils.mkdir_p(%w(policies policy_groups cookbook_artifacts).map { |d| File.join(dir, d) })
			File.write(File.join(dir, "policies", "#{lock["name"]}-#{lock["revision_id"]}.json"), JSON.generate(lock))
			File.write(File.join(dir, "policy_groups", "#{group}.json"), JSON.generate({ "policies" => { lock["name"] => { "revision_id" => lock["revision_id"] } } }))
			lock["cookbook_locks"].each do |cb, l|
				FileUtils.cp_r(File.join(File.dirname(lock_file), l["source"]), File.join(dir, "cookbook_artifacts", "#{cb}-#{l["identifier"]}"))
			end
			File.write(File.join(dir, "first.json"), JSON.generate({ "policy_name" => lock["name"], "policy_group" => group }))' \
			"policyfiles/$lock.lock.json" "$group" "$dir"
		ok=ok
		# shellcheck disable=SC2086 # args is several arguments
		CONN3X_CINC_DIR=$dir CONN3X_CINC_OUT=$dir/order.json CONN3X_CINC_RUN=$dir/run.json \
			"$cinc" --local-mode --config client.rb -j "$dir/first.json" $args --log_level error > "$dir/log" 2>&1 || ok=failed
		printf '%s\n  "%s": %s' "$sep" "$name" "$("$ruby" -rjson -e '
			out = { "ok" => ARGV[0] == "ok" }
			out["run"] = JSON.parse(File.read(ARGV[1])) if ARGV[0] == "ok"
			print JSON.generate(out)' "$ok" "$dir/run.json")"
		sep=','
		rm -rf "$dir"
	done <<- 'EOF'
		pol@prod pol prod
		pol@staging pol staging
		pol:extra@prod pol prod -n extra
		pol:nosuch@prod pol prod -n nosuch
		pol@prod-E pol prod -E prod
		polrole@prod polrole prod
		polmissing@prod polmissing prod
	EOF
	rm -rf /srv/c3x-policy
	printf '\n}\n'
	;;
*)
	echo "usage: sh chef.gen.sh order|layout|written|guards|users|cron|apt|yum|checkout|notify|attributes|templates|repo|bags|loops|scope|policy" >&2
	exit 2
	;;
esac

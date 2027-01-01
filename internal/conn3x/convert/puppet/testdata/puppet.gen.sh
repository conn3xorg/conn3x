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
#   sh puppet.gen.sh cron > cron.openvox.json
#   sh puppet.gen.sh hosts > hosts.openvox.json
#   sh puppet.gen.sh apt > apt.openvox.json (Debian only)
#   sh puppet.gen.sh yum > yum.openvox.json (Rocky Linux only)
#   sh puppet.gen.sh git > git.openvox.json
#   sh puppet.gen.sh lookup > lookup.openvox.json
#   sh puppet.gen.sh users > users.openvox.json (users-rpm.openvox.json on
#     Rocky Linux, whose system users and groups get other ids)
#   sh puppet.gen.sh dupes > dupes.openvox.json
#   sh puppet.gen.sh dupes_forge > dupes-forge.openvox.json (Debian only)
#   sh puppet.gen.sh refresh > refresh.openvox.json
#   sh puppet.gen.sh passes > passes.openvox.json (Debian only)
#   sh puppet.gen.sh alias > alias.openvox.json (Debian only)
#   sh puppet.gen.sh templates > templates.openvox.json
#   sh puppet.gen.sh templates_erb > templates-erb.openvox.json
#   sh puppet.gen.sh facts > facts-debian.openvox.json (facts-rocky.openvox.json
#     on Rocky Linux; facts-debian-arm64 and facts-rocky-arm64 are the
#     same on an arm64 host, recorded by hand, as CI runs on x86_64)
#   sh puppet.gen.sh defaults > defaults.openvox.json (Debian only)
#   sh puppet.gen.sh control > control.openvox.json (Debian only)
#   sh puppet.gen.sh each > each.openvox.json (Debian only)
#   sh puppet.gen.sh ctlhiera > ctlhiera.openvox.json (Debian only)
#   sh puppet.gen.sh interp > interp.openvox.json
#   sh puppet.gen.sh mapped > mapped.openvox.json
#   sh puppet.gen.sh unread > unread.openvox.json (Debian only)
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
# cron, hosts, apt, yum and git apply classes of the fixture module jobs/,
# each alone, with the cron, host and yumrepo modules openvox-agent
# bundles, and puppetlabs-apt and puppetlabs-vcsrepo, with
# puppetlabs-stdlib, which apt needs, installed in
# /etc/puppetlabs/code/modules. Each records whether the run succeeded,
# and what it left, as ../../chef/testdata/jobs.rb writes it, run with
# OpenVox's own Ruby, or as below. Like order, they change the host, so
# run them in a container.
#
# cron: the crontabs of root and nobody, with the time Puppet writes into
# its # HEADER lines as TIME. Needs cron installed.
#
# hosts: /etc/hosts, set up first with a c3x-gone and a c3x-two entry,
# line by line, with the time in its # HEADER lines as TIME.
#
# apt: what apt::source left in sources.list.d and keyrings; which of the
# files class apt manages are there after the run, none being before;
# then the error apt-get update gives with a repository step's deb822
# file for the same source beside them. Needs gpg installed.
#
# yum: the .repo file yumrepo left, and the key the file resource before
# it put in /etc/pki/rpm-gpg.
#
# git: the checkouts jobs::git left of a repository made here with fixed
# names and dates, so its commits are the same everywhere; and those
# jobs::git_present left, then again after main moves on and it's applied
# a second time. Needs git installed.
#
# lookup: classes lookup, lookup::explicit, lookup::strict, the four
# lookup::undef_* and the twelve lookup::unread_* of the control repo lookup/, each applied as the nodes app1, db1 and web1,
# named with --certname, with /srv/conn3x-fixture made afresh: whether
# the run succeeded and what each file it left holds, which is a class
# parameter or a lookup() as Puppet resolved it from Hiera on that node,
# set to ~, typed, from the module's data or by a dotted key among them;
# lookup::strict fails to compile where Hiera doesn't set its parameter,
# and each lookup::undef_* everywhere, as lookup() takes undef for the
# data type or the merge only with a default. The lookup::unread_*
# classes assign a lookup() to a variable nothing reads, or a class
# parameter's default: Puppet fails to compile unread_undef,
# unread_unset, unread_typed, unread_param, unread_float, unread_nil,
# unread_default and unread_fact all the same, and unread_host on app1,
# whose levels don't set lookup::node, and compiles unread_compiles,
# unread_found_default and unread_applies.
# Like order, it changes the host, so run it in a container.
#
# users: for each class of the fixture module users/, applied alone on a
# host with no c3x users or groups, then set up as below, whether the run
# succeeded and the users and groups it left, as
# ../../chef/testdata/users.rb writes them: which settles managehome's
# default, membership minimum and inclusive, a user or group with no
# ensure, and what managehome does when home changes. Like order, it
# changes the host, so run it in a container.
#
# dupes: for each class of the fixture module dupes/, which declares two
# resources of one type by one name, whether puppet apply --noop takes the
# catalog, or the error it refuses it with, files, lines and node left
# out; a resource that then fails, such as a gem package on a host
# without gem, doesn't count. dupes_forge does the same for the Forge
# types vcsrepo and apt::source, with the modules installed as for git.
#
# refresh: for each class of the fixture module refresh/, a run of puppet
# apply after each change to the host the class lists below, starting
# from an empty /srv/conn3x-fixture: the change, the resources the run
# changed, those it refreshed, and what its services and execs logged,
# in order. The
# services are init scripts in /srv/conn3x-fixture/init.d that log a
# start or stop that changes their state, driven by Puppet's base
# provider, set with collectors, as a container has no systemd:
# what Puppet does on a refresh is the service type's, and which
# command the systemd provider runs isn't recorded here. Like order, it
# changes the host, so run it in a container.
#
# passes: the same, for the classes whose resource in the middle of a
# chain is a cron, host, yumrepo, apt::source or vcsrepo, with the
# modules cron, hosts and git install, and git and cron installed.
#
# alias: for each class of the fixture module alias/ but refresh, which
# declares a resource with a title and a namevar that differ and refers
# to it by the namevar, whether puppet apply --noop finds it there or
# refuses the catalog for the reference; and for alias::refresh, applied
# for real twice, the second time after its file changes, what its execs
# logged. alias::name_first and alias::title_first declare a package
# titled with another's name, after it and before it, and record the
# order puppet apply --noop evaluates them in. Debian only, with the
# modules and tools passes needs.
#
# templates: each class of the control repo templates/, applied as the
# nodes app1 and web1, named with --certname, with /srv/conn3x-fixture
# made afresh: whether the run succeeded and what each file it left
# holds, as epp() rendered it: the ways a tag trims text, loops,
# conditions, a parameter tag with defaults, a parameter missing or not
# declared, a class's local variable, a value Hiera sets per node, what
# <%= %> prints, where a tag ends and %%> is written, an if with nothing
# in it, at the end or not, a comment that ends the template after
# text, and parameters of each data type the converter checks. Like
# order, it changes the host, so run it in a container.
#
# templates_erb: the same, for the classes of templates/ that render
# with template(), an ERB file: what @x, scope[] and scope.lookupvar
# read, if, elsif, else, unless and == on Puppet's values, each do,
# the ways a tag trims text, comments, <%% and %%>, and undef printed.
#
# facts: what conn3x_host reads on this host, as the script in
# internal/conn3x/modules/facts prints it; the os facts puppet facts show
# prints, and whether its processors.count and networking.ip are the CPU
# count and address conn3x_host reads, as those differ from host to host;
# then each class of the control repo branches/, applied with
# /srv/conn3x-fixture made afresh: whether the run succeeded, what each
# file it left holds, by its path there, and the order it evaluated its
# files and execs in. Like order, it changes the host, so run it in a
# container. Needs ip, from iproute2 or iproute.
#
# defaults: each class of the fixture modules defaults/ and inh/ of the
# control repo defaults/, applied alone with /srv/conn3x-fixture made
# afresh: whether the run succeeded, and if not the first error, files,
# lines and node left out; each file it left there, by name, with its
# mode, owner and content; the order it evaluated its files and execs
# in; and what its execs wrote to the log. That settles which resources
# a type's defaults and a default: body reach, by dynamic scope and
# not, and what a class sees of the class it inherits and takes from the
# scope that declared that class first. Like order, it
# changes the host, so run it in a container.
#
# control: the control repos control/ and those named ctl*/, each
# applied with no manifest of its own, so OpenVox compiles the
# environment's main manifest, as the nodes named with --certname, with
# /srv/conn3x-fixture made afresh: whether the run succeeded, and if not
# the first error, files and node left out; the order it evaluated its
# files in, by name; and each file it left, with its mode and content.
# That settles the order of a main manifest directory's files, and that
# its dotfiles and dot directories are skipped; which node definition a
# certname gets (an exact name in any case, then a regex, as Ruby reads
# it, then default, with strict hostname checking, and a certname in
# capitals refused); two node definitions of one name, in any case or as
# regexes with the same letters, a node name with other characters than
# letters, digits, _, - and ., and a regex Ruby refuses, such as a
# range from \w, each refusing every catalog; a main manifest with no
# node definition applying its top-scope code; a class name with a space
# or a NUL refused; top-scope code coming before the node's; how far a
# top-scope resource default reaches; and environment.conf's manifest
# and modulepath. Like order, it changes the host, so run it in a
# container.
#
# each: each class of the fixture module each/ of the control repo each/,
# applied alone as the node named with --certname, web1 unless the run
# names another, with /srv/conn3x-fixture made afresh: whether the run
# succeeded, and if not the first error, files, lines and node left
# out; each file it left there but the log, with its mode, owner and
# content; the order it evaluated its files and execs in; and what its
# execs wrote to the log. That settles which items a lambda runs for and
# in what order, what its parameters take, by index and over a hash,
# what it may assign and see, and what Puppet refuses. Like order, it
# changes the host, so run it in a container.
#
# ctlhiera: the control repos ctlhiera/, ctlhiera2/ and ctlhiera3/, whose
# main manifests classify each node from Hiera, with lookup() and
# .include, hiera_include, each and include, and ctlflat/, whose Hiera
# keeps common.yaml beside the certnames' files, applied as each node
# named below with --certname, the way control applies its repos and
# recorded the same way. Their Hiera has a level per certname, one per
# os.family, which this host's facts fill, and common.yaml, so that
# settles which classes each node gets, from which levels, by which
# merge, lookup_options, data type and default, in what order against
# the node's own includes, and what Puppet refuses. Like
# order, it changes the host, so run it in a container.
#
# interp: for each of the control repos interp/ to interp5/, for each node
# with facts in its facts/, every key its keys file names as puppet lookup
# gives it, named with --certname, as hiera does, or the first error it
# gives, files, lines and node left out: which settles what each
# interpolation in a Hiera value comes to, %{facts.x}, %{::x}, %{x},
# %{trusted.certname}, %{lookup('k')}, %{hiera('k')}, %{alias('k')},
# %{literal('%')}, %{scope('x')} and %{}, in a list, a hash key and
# lookup_options, and what Puppet refuses; then, applied with its class
# it, what %{scope('v')} and %{v} read in a class that sets $v.
#
# unread: for each node with facts in unread/facts/, every key unread/keys
# names as puppet lookup gives it, named with --certname: what a host
# gets from a level the converter can't fill, role/%{facts.role}.yaml,
# against the levels around it, one per node and site.yaml above it,
# common.yaml below, and a key lookup_options merges.
#
# mapped: for each of the control repos mapped/, mapped2/ and mapped_*/,
# whose levels map a list fact to one file each, for each node with facts
# in its facts/, every key its keys file names as puppet lookup gives it,
# and the classes merged unique, as Hiera classification reads them, or
# the error
# lookup gives: which settles the order of the files a list maps among
# themselves and the other levels, and what a missing fact, an empty
# list, one value, repeats, numbers, nested lists and lookup_options give.
#
# parse: for each manifest in parse/, whether puppet parser validate takes
# it, or the line it refuses it at and why.
set -eu
puppet=${PUPPET:-/opt/puppetlabs/bin/puppet}
missing=__conn3x_not_found__
ruby=${puppet%/bin/*}/puppet/bin/ruby
# The time Puppet writes into the # HEADER lines of a file it rewrites.
untime='s/autogenerated at [0-9]\{4\}-[0-9: +-]*[0-9]/autogenerated at TIME/g'

# jobs applies jobs::$1 and prints ok or failed.
jobs() {
	if "$puppet" apply --environmentpath "$PWD" --environment jobs --color=false \
		--detailed-exitcodes -e "include jobs::$1" > /dev/null 2>&1; then
		echo ok
	else
		case $? in 2) echo ok ;; *) echo failed ;; esac
	fi
}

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
	for class in basic arrows includes contain defines defines_late auto failure cycle selfreq selfempty cyca late; do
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
			# The error is escaped for JSON: a hash key's carries quotes.
			v=$(printf '%s\n' "$out" | sed -n 's/^Error: Could not parse for environment [a-z]*: \(.*\) (file: [^,]*, line: \([0-9]*\), column: [0-9]*)$/\2 \1/p' | head -1 |
				sed 's/\\/\\\\/g; s/"/\\"/g; s/^\([0-9]*\) \(.*\)$/{"line": \1, "error": "\2"}/')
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
cron)
	clean() {
		crontab -r -u root > /dev/null 2>&1 || true
		crontab -r -u nobody > /dev/null 2>&1 || true
	}
	printf '{'
	sep=''
	for class in cron cron_percent; do
		clean
		ok=$(jobs "$class")
		printf '%s\n  "jobs::%s": %s' "$sep" "$class" "$("$ruby" ../../chef/testdata/jobs.rb cron "$ok" | sed "$untime")"
		sep=','
	done
	clean
	printf '\n}\n'
	;;
hosts)
	cp /etc/hosts /tmp/conn3x-hosts
	# What jobs::hosts finds there; TestHostMatchesOpenVox starts from the same.
	printf '127.0.0.1\tlocalhost\n192.0.2.9 c3x-gone\n192.0.2.7   c3x-two  # old\n' > /etc/hosts
	ok=$(jobs hosts)
	printf '{\n  "jobs::hosts": {"ok": %s, "lines": [%s]}\n}\n' "$([ "$ok" = ok ] && echo true || echo false)" \
		"$(sed "$untime"'; s/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g; s/.*/"&"/' /etc/hosts | paste -sd, -)"
	cat /tmp/conn3x-hosts > /etc/hosts
	;;
apt)
	clean() { rm -f /etc/apt/sources.list.d/c3x* /etc/apt/keyrings/c3x* /etc/apt/keyrings/conn3x-c3x*; }
	managed='/etc/apt/sources.list /etc/apt/preferences /etc/apt/apt.conf.d/15update-stamp'
	clean
	rm -f $managed
	ok=$(jobs apt)
	left=$(for f in $managed; do [ -e "$f" ] && printf '"%s"\n' "$f"; done | paste -sd, -)
	# What a repository step writes for the same source, as the
	# repository module page has it.
	cp jobs/modules/jobs/files/c3x.asc /etc/apt/keyrings/conn3x-c3xrepo.asc
	printf '# Managed by Conn3x.\nTypes: deb\nURIs: https://c3x.invalid/debian\nSuites: trixie\nComponents: main contrib\nSigned-By: /etc/apt/keyrings/conn3x-c3xrepo.asc\n' > /etc/apt/sources.list.d/c3xrepo.sources
	conflict=$(apt-get -q update 2>&1 | grep '^E: ' | head -n 1 || true)
	rm -f /etc/apt/sources.list.d/c3xrepo.sources /etc/apt/keyrings/conn3x-c3xrepo.asc
	printf '{\n  "jobs::apt": %s,\n  "class apt": [%s]\n}\n' "$("$ruby" ../../chef/testdata/jobs.rb apt "$ok" "$conflict")" "$left"
	clean
	rm -f $managed
	;;
yum)
	clean() { rm -f /etc/yum.repos.d/c3x* /etc/pki/rpm-gpg/c3x*; }
	clean
	ok=$(jobs yum)
	printf '{\n  "jobs::yum": %s\n}\n' "$("$ruby" ../../chef/testdata/jobs.rb yum "$ok")"
	clean
	;;
git)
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
	)
	printf '{'
	sep=''
	for class in git git_present git_present_again; do
		case $class in
		git_present_again)
			(
				cd /srv/conn3x-git/work
				export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@conn3x.invalid GIT_AUTHOR_DATE=2026-01-02T00:00:00Z
				export GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=fixture@conn3x.invalid GIT_COMMITTER_DATE=2026-01-02T00:00:00Z
				echo four > f
				git commit -q -am four
				git push -q ../src.git main
			)
			ok=$(jobs git_present)
			;;
		*)
			rm -rf /srv/c3x
			ok=$(jobs "$class")
			;;
		esac
		printf '%s\n  "jobs::%s": %s' "$sep" "$class" "$("$ruby" ../../chef/testdata/jobs.rb checkout "$ok")"
		sep=','
	done
	rm -rf /srv/c3x /srv/conn3x-git
	printf '\n}\n'
	;;
lookup)
	fixture=/srv/conn3x-fixture
	printf '{'
	sep=''
	for class in lookup lookup::explicit lookup::strict lookup::undef_type lookup::undef_type_first lookup::undef_both lookup::undef_merge lookup::unread_undef lookup::unread_unset lookup::unread_typed lookup::unread_compiles lookup::unread_param lookup::unread_float lookup::unread_nil lookup::unread_default lookup::unread_found_default lookup::unread_fact lookup::unread_host lookup::unread_applies; do
		for node in app1 db1 web1; do
			rm -rf "$fixture"
			mkdir -p "$fixture"
			ok=true
			"$puppet" apply --environmentpath "$PWD" --environment lookup --certname "$node" --color=false \
				--detailed-exitcodes -e "include $class" > /dev/null 2>&1 || case $? in 2) ;; *) ok=false ;; esac
			files=$(for f in "$fixture"/*; do [ -f "$f" ] && printf '"%s": "%s"\n' "${f##*/}" "$(cat "$f")"; done | paste -sd, -)
			printf '%s\n  "%s %s": {"ok": %s, "files": {%s}}' "$sep" "$class" "$node" "$ok" "$files"
			sep=','
		done
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
users)
	clean() {
		getent passwd | cut -d: -f1 | grep '^c3x' | while read -r u; do userdel -r "$u" 2> /dev/null || userdel "$u"; done
		getent group | cut -d: -f1 | grep '^c3x' | while read -r g; do groupdel "$g"; done
		rm -rf /srv/c3xfull /srv/c3xold /srv/c3xnew
	}
	printf '{'
	sep=''
	for class in basic minimum inclusive noensure move password; do
		clean
		# What each class finds there; TestUsersMatchOpenVox starts from the same.
		case $class in
		minimum | inclusive) groupadd c3xpre && groupadd c3xteam && useradd -M -G c3xpre c3xmember ;;
		move) mkdir -p /srv && useradd -m -d /srv/c3xold c3xmove && touch /srv/c3xold/keep ;;
		esac
		ok=ok
		"$puppet" apply --environmentpath "$PWD" --environment users --color=false \
			--detailed-exitcodes -e "include users::$class" > /dev/null 2>&1 || case $? in 2) ;; *) ok=failed ;; esac
		printf '%s\n  "users::%s": %s' "$sep" "$class" "$("${puppet%/bin/*}/puppet/bin/ruby" ../../chef/testdata/users.rb "$ok")"
		sep=','
	done
	clean
	printf '\n}\n'
	;;
dupes | dupes_forge)
	if [ "$1" = dupes ]; then
		classes='user user_rev group package service file exec package_providers package_same_provider
			package_command package_same_command package_provider_one package_defaults package_defaults_same
			package_defaults_one package_defaults_after exec_title file_slash file_double file_name define_name
			user_cross service_cross file_cross package_cross package_undef file_dot file_dotdot file_trail_dot
			file_title_raw file_titles_dot file_titles_double file_titles_both file_path_raw_title file_path_title
			cron_name cron_cross host_name host_cross yumrepo_name yumrepo_cross'
	else
		classes='vcsrepo_path vcsrepo_slash vcsrepo_cross apt_source_name apt_source_cross'
	fi
	printf '{'
	sep=''
	for class in $classes; do
		out=$("$puppet" apply --noop --environmentpath "$PWD" --environment dupes --color=false \
			-e "include dupes::$class" 2>&1) || true
		v=$(printf '%s\n' "$out" | grep -v '^Error: /Stage\[\|^Error: Could not prefetch' | sed -n 's/^Error: //p' | head -1 |
			sed 's/ at (file: [^)]*)//g; s/ (file: [^)]*)//g; s/ on node [^ ]*$//; s/"/\\"/g; s/.*/"&"/')
		printf '%s\n  "dupes::%s": %s' "$sep" "$class" "${v:-\"ok\"}"
		sep=','
	done
	printf '\n}\n'
	;;
refresh | passes)
	fixture=/srv/conn3x-fixture
	here=$PWD
	drift() { for f; do echo drifted > "$fixture/$f"; done; }
	up() { for n; do touch "$fixture/run/$n"; done; }
	down() { for n; do rm -f "$fixture/run/$n"; done; }
	refs() {
		printf '%s\n' "$out" | sed -n "s#^Notice: /Stage\[main\]/[^/]*/\([A-Z][a-z]*\[[^]]*\]\)$1#\"\1\"#p" | awk '!seen[$0]++' | paste -sd, -
	}
	printf '{'
	csep=''
	classes='basic stopped execs again many from klass chain through pass_file pass_package pass_exec pass_service pass_user pass_group pass_class pass_define'
	[ "$1" = passes ] && classes='pass_cron pass_host pass_yumrepo pass_apt pass_vcsrepo'
	for class in $classes; do
		rm -rf "$fixture"
		mkdir -p "$fixture/init.d" "$fixture/run"
		case $class in
		pass_vcsrepo)
			git init -q --bare "$fixture/src.git"
			git -C "$fixture" -c init.defaultBranch=main init -q work
			git -C "$fixture/work" -c user.name=c3x -c user.email=c3x@example.invalid commit -q --allow-empty -m one
			git -C "$fixture/work" push -q "$fixture/src.git" HEAD:main
			;;
		pass_yumrepo) mkdir -p /etc/yum.repos.d ;;
		esac
		drive=''
		for n in a b c; do
			drive="$drive Service <| title == '$n' |> { provider => base, start => '$fixture/init.d/$n start', stop => '$fixture/init.d/$n stop', status => '$fixture/init.d/$n status' }"
			printf '#!/bin/sh\nrun=%s/run/%s log=%s/log\ncase "$1" in\n%s\n%s\n%s\n*) exit 2 ;;\nesac\n' "$fixture" "$n" "$fixture" \
				"start) [ -e \$run ] || { touch \$run; echo '$n start' >> \$log; } ;;" \
				"stop) if [ -e \$run ]; then rm \$run; echo '$n stop' >> \$log; fi ;;" \
				'status) [ -e $run ] || exit 3 ;;' > "$fixture/init.d/$n"
			chmod 0755 "$fixture/init.d/$n"
		done
		# Each apply's name and what's done to the host before it.
		case $class in
		basic) applies='first:true again:true drift:drift_a.conf stopped:down_a,drift_a.conf both:down_b,drift_a.conf started:down_a' ;;
		stopped) applies='first:true running:up_b_c,drift_b.conf down:drift_b.conf again:true' ;;
		execs) applies='first:true again:true drift:drift_e.conf skip:touch_skip,drift_e.conf stopped:rm_skip,down_a,drift_e.conf' ;;
		again) applies='first:true again:true drift:drift_p.conf' ;;
		many) applies='first:true all:drift_1.conf_2.conf_3.conf one:drift_3.conf again:true' ;;
		from) applies='first:true one:drift_c2.conf both:drift_c1.conf_c2.conf again:true' ;;
		klass) applies='first:true drift:drift_k.conf again:true stopped:down_b_c,drift_k.conf' ;;
		chain) applies='first:true again:true drift:drift_p.conf' ;;
		through) applies='first:true again:true drift:drift_t.conf' ;;
		pass_*) applies="first:true drift:drift_${class#pass_}.conf" ;;
		esac
		printf '%s\n  "refresh::%s": [' "$csep" "$class"
		csep=','
		asep=''
		for a in $applies; do
			name=${a%%:*}
			for cmd in $(printf '%s' "${a#*:}" | tr , ' '); do
				(cd "$fixture" && $(printf '%s' "$cmd" | tr _ ' '))
			done
			: > "$fixture/log"
			ok=true
			out=$(cd / && "$puppet" apply --environmentpath "$here" --environment refresh --color=false \
				--detailed-exitcodes -e "$drive include refresh::$class" 2>&1) ||
				case $? in 2) ;; *) ok=false ;; esac
			printf '%s\n    {"name": "%s", "before": "%s", "ok": %s, "changed": [%s], "refreshed": [%s], "log": [%s]}' "$asep" "$name" "${a#*:}" "$ok" \
				"$(refs '/[a-z_]*: .*')" "$(refs ": Triggered 'refresh' from .*")" "$(sed 's/.*/"&"/' "$fixture/log" | paste -sd, -)"
			asep=','
		done
		printf '\n  ]'
	done
	rm -rf "$fixture"
	if [ "$1" = passes ]; then
		crontab -r -u root > /dev/null 2>&1 || true
		grep -v c3x-pass /etc/hosts > /tmp/conn3x-hosts || true
		cat /tmp/conn3x-hosts > /etc/hosts
		rm -f /etc/yum.repos.d/c3xpass.repo /etc/apt/sources.list.d/c3xpass.list
	fi
	printf '\n}\n'
	;;
alias)
	fixture=/srv/conn3x-fixture
	here=$PWD
	printf '{'
	sep=''
	for class in apt_source cron exec file group host package service user vcsrepo yumrepo; do
		rm -rf "$fixture"
		mkdir -p "$fixture"
		out=$(cd / && "$puppet" apply --noop --environmentpath "$here" --environment alias --color=false \
			-e "include alias::$class" 2>&1) || true
		# The probe only applies when the catalog took the reference.
		found='"neither"'
		if printf '%s\n' "$out" | grep -q "Could not find resource"; then
			found=false
		elif printf '%s\n' "$out" | grep -q 'Notify\[probe\]'; then
			found=true
		fi
		printf '%s\n  "alias::%s": {"found": %s}' "$sep" "$class" "$found"
		sep=','
	done
	# Which a reference by a title that's also another's name reaches,
	# by the order puppet apply evaluates them in.
	for class in name_first title_first; do
		order=$(cd / && "$puppet" apply --noop --environmentpath "$here" --environment alias --color=false \
			--verbose --evaltrace -e "include alias::$class" 2>&1 |
			sed -n 's#^Info: .*/\(\(Package\|Notify\)\[.*\]\): Starting to evaluate the resource.*#"\1"#p' | paste -sd, -) || true
		printf '%s\n  "alias::%s": {"order": [%s]}' "$sep" "$class" "$order"
	done
	rm -rf "$fixture"
	mkdir -p "$fixture"
	printf '%s\n  "alias::refresh": [' "$sep"
	rsep=''
	for run in first drift; do
		[ $run = drift ] && echo drifted > "$fixture/x"
		: > "$fixture/log"
		ok=true
		(cd / && "$puppet" apply --environmentpath "$here" --environment alias --color=false \
			--detailed-exitcodes -e "include alias::refresh") > /dev/null 2>&1 || case $? in 2) ;; *) ok=false ;; esac
		printf '%s\n    {"name": "%s", "ok": %s, "log": [%s]}' "$rsep" "$run" "$ok" "$(sed 's/.*/"&"/' "$fixture/log" | paste -sd, -)"
		rsep=','
	done
	printf '\n  ]\n}\n'
	rm -rf "$fixture"
	userdel c3xalias > /dev/null 2>&1 || true
	groupdel c3xalias > /dev/null 2>&1 || true
	;;
templates | templates_erb)
	fixture=/srv/conn3x-fixture
	classes='trim loops conds params missing extra scope host prints quirks empty_if empty_if_last empty_if_trim empty_if_ws tail_comment badtype baddefault types'
	[ "$1" = templates_erb ] && classes='erb_vars erb_conds erb_loops erb_trim erb_undef'
	printf '{'
	sep=''
	for class in $classes; do
		for node in app1 web1; do
			rm -rf "$fixture"
			mkdir -p "$fixture"
			ok=true
			"$puppet" apply --environmentpath "$PWD" --environment templates --certname "$node" --color=false \
				--detailed-exitcodes -e "include templates::$class" > /dev/null 2>&1 || case $? in 2) ;; *) ok=false ;; esac
			files=$("$ruby" -rjson -e 'puts JSON.generate(Dir[File.join(ARGV[0], "*")].sort.to_h { |f| [File.basename(f), File.read(f)] })' "$fixture")
			printf '%s\n  "templates::%s %s": {"ok": %s, "files": %s}' "$sep" "$class" "$node" "$ok" "$files"
			sep=','
		done
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
facts)
	. /etc/os-release
	ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')
	[ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | awk '{ print $1 }')
	"$puppet" facts show os processors networking --render-as json |
		"$ruby" -rjson -e 'f = JSON.parse($stdin.read)
			h = {id: ARGV[0], like: ARGV[1], version: ARGV[2], codename: ARGV[3], arch: ARGV[4]}
			puts JSON.pretty_generate({"conn3x_host" => h, "os" => f["os"],
				"processors_count_is_nproc" => f["processors"]["count"] == ARGV[5].to_i,
				"networking_ip_is_ipv4" => f["networking"]["ip"] == ARGV[6]})[0..-3] + ","' \
		"$ID" "${ID_LIKE-}" "$VERSION_ID" "${VERSION_CODENAME-${UBUNTU_CODENAME-}}" "$(uname -m)" "$(nproc)" "$ip"
	fixture=/srv/conn3x-fixture
	printf '  "branches": {'
	sep=''
	for class in branches branches::case branches::release branches::ops branches::nested branches::values branches::autoreq branches::order_req branches::order_class branches::order_auto branches::order_late; do
		rm -rf "$fixture"
		mkdir -p "$fixture"
		ok=true
		out=$("$puppet" apply --environmentpath "$PWD" --environment branches --color=false \
			--verbose --evaltrace --detailed-exitcodes -e "include $class" 2>&1) || case $? in 2) ;; *) ok=false ;; esac
		files=$(cd "$fixture" && find . -type f | sort | while read -r f; do printf '"%s": "%s"\n' "${f#./}" "$(cat "$f")"; done | paste -sd, -)
		order=$(printf '%s\n' "$out" | sed -n 's#^Info: .*/\(\(Exec\|File\)\[.*\]\): Starting to evaluate the resource.*#"\1"#p' | paste -sd, -)
		printf '%s\n    "%s": {"ok": %s, "files": {%s}, "order": [%s]}' "$sep" "$class" "$ok" "$files" "$order"
		sep=','
	done
	rm -rf "$fixture"
	printf '\n  }\n}\n'
	;;
defaults)
	fixture=/srv/conn3x-fixture
	printf '{'
	sep=''
	for class in defaults::same defaults::multi defaults::multi_same defaults::define defaults::define_late \
		defaults::define_class defaults::meta defaults::notify defaults::before defaults::fact \
		defaults::reach defaults::reach_after defaults::block defaults::block_last defaults::block_both \
		defaults::exec_path defaults::grow defaults::hidden defaults::deep defaults::deep_define \
		defaults::deep_class defaults::deep_rd defaults::deep_pi defaults::late_reach defaults::dup_branches \
		defaults::tmpl defaults::tmpl_epp defaults::tmpl_file defaults::tmpl_skip defaults::param defaults::param_fn \
		defaults::param_define defaults::param_skip defaults::tmpl_join defaults::tmpl_unset defaults::tmpl_list \
		defaults::tmpl_call defaults::tmpl_qmark defaults::tmpl_evalloop \
		inh inh::reader inh::multi inh::res inh::both inh::first inh::reach inh::reach_late \
		inh::reach_define inh::reach_exec inh::hidden inh::deep; do
		rm -rf "$fixture"
		mkdir -p "$fixture"
		ok=true
		out=$("$puppet" apply --environmentpath "$PWD" --environment defaults --color=false \
			--verbose --evaltrace --detailed-exitcodes -e "include $class" 2>&1) || case $? in 2) ;; *) ok=false ;; esac
		err=$(printf '%s\n' "$out" | sed -n 's/^Error: //p' | head -1 |
			sed 's/ at (file: [^)]*)//g; s/ (file: [^)]*)//g; s/ on node [^ ]*$//; s/\\/\\\\/g; s/"/\\"/g')
		files=$("$ruby" -rjson -retc -e 'puts JSON.generate(Dir[File.join(ARGV[0], "*")].sort.reject { |f| File.basename(f) == "log" }.to_h { |f|
			s = File.stat(f)
			[File.basename(f), {"mode" => format("%o", s.mode & 07777), "owner" => Etc.getpwuid(s.uid).name, "content" => File.read(f)}] })' "$fixture")
		order=$(printf '%s\n' "$out" | sed -n 's#^Info: .*/\(\(Exec\|File\)\[.*\]\): Starting to evaluate the resource.*#"\1"#p' | paste -sd, -)
		log=''
		[ -f "$fixture/log" ] && log=$(sed 's/.*/"&"/' "$fixture/log" | paste -sd, -)
		printf '%s\n  "%s": {"ok": %s, "error": "%s", "files": %s, "order": [%s], "log": [%s]}' "$sep" "$class" "$ok" "$err" "$files" "$order" "$log"
		sep=','
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
each)
	fixture=/srv/conn3x-fixture
	printf '{'
	sep=''
	for run in basic index typed typed_bad hash hash_pair hashes nested dup dup_index var func order refs \
		local leak shadow reassign outer three empty numbers fact common per_node per_node:db1 secret \
		default_param undef_item index_hash reassign_param reassign_twice nested_shadow when qual qual2 hash_after \
		reserved_trusted reserved_facts reserved_server_facts reserved_title reserved_name hiera_hash \
		secret_list secret_hash secret_param q_inh q_inh2 q_inh3 q_noown; do
		class=each::${run%%:*}
		node=web1
		case $run in *:*) node=${run#*:} ;; esac
		rm -rf "$fixture"
		mkdir -p "$fixture"
		ok=true
		out=$("$puppet" apply --environmentpath "$PWD" --environment each --certname "$node" --color=false \
			--verbose --evaltrace --detailed-exitcodes -e "include $class" 2>&1) || case $? in 2) ;; *) ok=false ;; esac
		err=$(printf '%s\n' "$out" | sed -n 's/^Error: //p' | head -1 |
			sed 's/ at (file: [^)]*)//g; s/ (file: [^)]*)//g; s/ on node [^ ]*$//; s/\\/\\\\/g; s/"/\\"/g')
		files=$("$ruby" -rjson -retc -e 'puts JSON.generate(Dir[File.join(ARGV[0], "*")].sort.reject { |f| File.basename(f) == "log" }.to_h { |f|
			s = File.stat(f)
			[File.basename(f), {"mode" => format("%o", s.mode & 07777), "owner" => Etc.getpwuid(s.uid).name, "content" => File.read(f)}] })' "$fixture")
		order=$(printf '%s\n' "$out" | sed -n 's#^Info: .*/\(\(Exec\|File\)\[.*\]\): Starting to evaluate the resource.*#"\1"#p' | paste -sd, -)
		log=''
		[ -f "$fixture/log" ] && log=$(sed 's/.*/"&"/' "$fixture/log" | paste -sd, -)
		printf '%s\n  "%s %s": {"ok": %s, "error": "%s", "files": %s, "order": [%s], "log": [%s]}' "$sep" "$class" "$node" "$ok" "$err" "$files" "$order" "$log"
		sep=','
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
ctlhiera)
	fixture=/srv/conn3x-fixture
	printf '{'
	sep=''
	runs=''
	for node in first1 first2 uniq1 deep1 hash1 opts1 optfirst1 hinc1 hopts1 each1 incl1 dflt1 nodef1 str1 \
		notype1 typed1 single1 web1 plain2 bad1 unk1 dup1; do
		runs="$runs ctlhiera:$node"
	done
	for node in u2 u3 u3u u4 u4u t3u t4u lon1 lon2 lon3 d1 d2 d3 d5 d7 n1 n2 n3 n4 c1 e1 e2 e3 e4 e5 k1 k2 g1 g2 g3 g4 \
		i1 p1 p2 s1 s3 h1 h2 h3 h4 o1 o2 o3 o4 r1 r2 w1.example.com zz9 f1 x1 y1; do
		runs="$runs ctlhiera2:$node"
	done
	for node in eh1 eh2 oh1 oh2 sd1 ld1 mx2 hs1 hs2 ty1 ty2 ty3 hi1 hi2 hi3 in1 in2 in3 in4 in5 in6 in7 in8 in9 \
		in10 in11 in12 in13 dm1 dm2 gd1; do
		runs="$runs ctlhiera3:$node"
	done
	for run in $runs ctlflat:web1 ctlflat:web2 ctlflat:web3; do
		env=${run%%:*}
		node=${run#*:}
		rm -rf "$fixture"
		mkdir -p "$fixture"
		ok=true
		out=$("$puppet" apply --environmentpath "$PWD" --environment "$env" --certname "$node" --color=false \
			--verbose --evaltrace --detailed-exitcodes < /dev/null 2>&1) || case $? in 2) ;; *) ok=false ;; esac
		err=$(printf '%s\n' "$out" | sed -n 's/^Error: //p' | head -1 |
			sed 's/ (file: [^)]*)//g; s/ on node [^ ]*$//; s/\\/\\\\/g; s/"/\\"/g')
		order=$(printf '%s\n' "$out" | sed -n 's#^Info: .*/File\[/srv/conn3x-fixture/\(.*\)\]: Starting to evaluate the resource.*#"\1"#p' | paste -sd, -)
		printf '%s\n  "%s %s": {"ok": %s, "error": "%s", "order": [%s]}' "$sep" "$env" "$node" "$ok" "$err" "$order"
		sep=','
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
unread)
	printf '{'
	nsep=''
	for f in unread/facts/*.json; do
		node=$(basename "$f" .json)
		printf '%s\n  "%s": {' "$nsep" "$node"
		nsep=','
		ksep=''
		while read -r key; do
			if v=$("$puppet" lookup --environmentpath "$PWD" --environment unread \
				--certname "$node" --facts "$f" --render-as json "$key" 2> /dev/null); then
				printf '%s\n    "%s": {"value": %s}' "$ksep" "$key" "$(printf '%s' "$v" | tr '\n' ' ')"
			else
				printf '%s\n    "%s": {"error": "not found"}' "$ksep" "$key"
			fi
			ksep=','
		done < unread/keys
		printf '\n  }'
	done
	printf '\n}\n'
	;;
interp)
	printf '{'
	nsep=''
	for env in interp interp2 interp3 interp4 interp5; do
		for f in $env/facts/*.json; do
			node=$(basename "$f" .json)
			printf '%s\n  "%s %s": {' "$nsep" "$env" "$node"
			nsep=','
			ksep=''
			while read -r key; do
				if v=$("$puppet" lookup --environmentpath "$PWD" --environment $env \
					--certname "$node" --facts "$f" --render-as json "$key" 2> /tmp/interp.err); then
					printf '%s\n    "%s": {"value": %s}' "$ksep" "$key" "$(printf '%s' "$v" | tr '\n' ' ')"
				else
					err=$(sed "s/$(printf '\033')\[[0-9;]*m//g" /tmp/interp.err | sed -n 's/^Error: //p' | head -1)
					# Some errors puppet lookup prints only with --explain, last.
					[ -n "$err" ] || err=$("$puppet" lookup --environmentpath "$PWD" --environment $env \
						--certname "$node" --facts "$f" --explain "$key" 2>&1 | tail -1)
					err=$(printf '%s\n' "$err" | sed 's/ (file: [^)]*)//g; s/ on node [^ ]*$//; s/\\/\\\\/g; s/"/\\"/g')
					printf '%s\n    "%s": {"error": "%s"}' "$ksep" "$key" "$err"
				fi
				ksep=','
			done < $env/keys
			printf '\n  }'
		done
	done
	fixture=/srv/conn3x-fixture
	rm -rf "$fixture"
	mkdir -p "$fixture"
	"$puppet" apply --environmentpath "$PWD" --environment interp --certname web1 --color=false \
		-e 'include it' > /dev/null 2>&1 || true
	printf ',\n  "class it": {'
	sep=''
	for k in scl sclq sclv; do
		printf '%s"%s": "%s"' "$sep" "$k" "$(cat "$fixture/$k" 2> /dev/null)"
		sep=', '
	done
	printf '}'
	rm -rf "$fixture"
	# Interpolation in lookup_options, which every lookup reads.
	printf ',\n  "interpopts web1": {'
	sep=''
	for key in k plain; do
		if v=$("$puppet" lookup --environmentpath "$PWD" --environment interpopts --certname web1 \
			--facts interp/facts/web1.json --render-as json "$key" 2> /dev/null); then
			printf '%s"%s": {"value": %s}' "$sep" "$key" "$v"
		else
			err=$("$puppet" lookup --environmentpath "$PWD" --environment interpopts --certname web1 \
				--facts interp/facts/web1.json --explain "$key" 2>&1 | tail -1 | sed 's/\\/\\\\/g; s/"/\\"/g')
			printf '%s"%s": {"error": "%s"}' "$sep" "$key" "$err"
		fi
		sep=', '
	done
	printf '}\n}\n'
	;;
mapped)
	# What Windows can't hold, mapped2/odd lists, is written here.
	awk -v dir=mapped2/data 'NR <= 2 { next } $0 == "---" { path = ""; next }
		!path { path = dir "/" $0; next } { print > path }' mapped2/odd
	printf '{'
	nsep=''
	for env in mapped mapped2 mapped_ns mapped_idx mapped_shadow mapped_str mapped_sp mapped_colons mapped_twice \
		mapped_trusted mapped_mark mapped_fallback mapped_fallback_above; do
		for f in $env/facts/*.json; do
			node=$(basename "$f" .json)
			printf '%s\n  "%s %s": {' "$nsep" "$env" "$node"
			nsep=','
			ksep=''
			while read -r key; do
				for merge in '' unique; do
					name=$key
					[ -n "$merge" ] && { [ "$key" = classes ] || continue; name="$key --merge $merge"; }
					if v=$("$puppet" lookup --environmentpath "$PWD" --environment $env --certname "$node" --facts "$f" \
						--render-as json ${merge:+--merge $merge} "$key" 2> /dev/null); then
						printf '%s\n    "%s": {"value": %s}' "$ksep" "$name" "$(printf '%s' "$v" | tr '\n' ' ')"
					else
						err=$("$puppet" lookup --environmentpath "$PWD" --environment $env --certname "$node" --facts "$f" \
							${merge:+--merge $merge} --explain "$key" 2>&1 | tail -1 | sed "s/$(printf '\033')\[[0-9;]*m//g" | sed 's/\\/\\\\/g; s/"/\\"/g')
						printf '%s\n    "%s": {"error": "%s"}' "$ksep" "$name" "$err"
					fi
					ksep=','
				done
			done < $env/keys
			printf '\n  }'
		done
	done
	printf '\n}\n'
	;;
control)
	fixture=/srv/conn3x-fixture
	printf '{'
	sep=''
	for run in control:web1.example.com control:web2.example.com control:web3.example.com \
		control:web4.example.com control:db1.example.com control:dbx.example.com control:app1 \
		control:app1.example.com control:multi1.example.com control:other.example.com \
		control:DB2.example.com ctlconf:web1.example.com ctlconf:other.example.com ctldup:other ctldupname:other \
		ctlnone:x ctlre:na 'ctlre:n]' ctlre:pab ctlre:up1 ctlre:qr ctlre:zz ctlre:web ctlre:web12 ctlbadname:x ctlbadre:x \
		ctlbadrange:x ctlbadclass:x ctlnul:x; do
		env=${run%%:*}
		node=${run#*:}
		rm -rf "$fixture"
		mkdir -p "$fixture"
		ok=true
		# No manifest and nothing on stdin: puppet apply compiles the
		# environment's main manifest.
		out=$("$puppet" apply --environmentpath "$PWD" --environment "$env" --certname "$node" --color=false \
			--verbose --evaltrace --detailed-exitcodes < /dev/null 2>&1) || case $? in 2) ;; *) ok=false ;; esac
		# A settings error is in colour whatever --color says.
		err=$(printf '%s\n' "$out" | sed "s/$(printf '\033')\[[0-9;]*m//g" | sed -n 's/^Error: //p' | head -1 |
			sed 's/ (file: [^)]*)//g; s/ on node [^ ]*$//; s/\\/\\\\/g; s/"/\\"/g')
		files=$("$ruby" -rjson -e 'puts JSON.generate(Dir[File.join(ARGV[0], "*")].sort.to_h { |f|
			[File.basename(f), {"mode" => format("%o", File.stat(f).mode & 07777), "content" => File.read(f)}] })' "$fixture")
		order=$(printf '%s\n' "$out" | sed -n 's#^Info: .*/File\[/srv/conn3x-fixture/\(.*\)\]: Starting to evaluate the resource.*#"\1"#p' | paste -sd, -)
		printf '%s\n  "%s %s": {"ok": %s, "error": "%s", "order": [%s], "files": %s}' "$sep" "$env" "$node" "$ok" "$err" "$order" "$files"
		sep=','
	done
	rm -rf "$fixture"
	printf '\n}\n'
	;;
*)
	echo "usage: sh puppet.gen.sh hiera|unread|order|parse|written|guards|cron|hosts|apt|yum|git|lookup|users|dupes|dupes_forge|refresh|passes|alias|templates|templates_erb|facts|defaults|control" >&2
	exit 2
	;;
esac

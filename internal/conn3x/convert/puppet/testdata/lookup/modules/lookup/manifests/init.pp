# Each file holds a value as Puppet resolves it on the node: set in
# common.yaml, set per node, unset so the default is used, set to ~,
# typed, from the module's own data, and looked up with lookup(), with
# a default and without one, and by a dotted key, with a part of
# digits (also with a leading : or +, and too big for an int) and with
# a space after a dot.
class lookup (
  String $common = 'default common',
  String $node = 'default node',
  String $unset = 'default unset',
  String $undef_p = 'default undef',
  Integer $port = 80,
  Boolean $enabled = true,
  String $mod = 'default mod',
) {
  $extra = lookup('lookup::extra', String, 'first', 'extra default')
  $extra_undef = lookup('lookup::extra', undef, undef, 'extra default')
  $shared = lookup('lookup::shared')
  $undef_l = lookup('lookup::undef_p', undef, undef, 'lookup default')
  $dotted = lookup('lookup::settings.colour', undef, undef, 'dotted default')
  $dotted_missing = lookup('lookup::settings.nope', undef, undef, 'dotted default')
  $numbered = lookup('lookup::numbered.1', undef, undef, 'numbered default')
  $numbered_colon = lookup('lookup::numbered.:1', undef, undef, 'numbered default')
  $numbered_plus = lookup('lookup::numbered.+1', undef, undef, 'numbered default')
  $numbered_big = lookup('lookup::numbered.99999999999999999999', undef, undef, 'numbered default')
  $spaced = lookup('lookup::settings. colour', undef, undef, 'spaced default')
  file { '/srv/conn3x-fixture/common': content => $common }
  file { '/srv/conn3x-fixture/node': content => $node }
  file { '/srv/conn3x-fixture/unset': content => $unset }
  file { '/srv/conn3x-fixture/extra': content => $extra }
  file { '/srv/conn3x-fixture/extra_undef': content => $extra_undef }
  file { '/srv/conn3x-fixture/shared': content => $shared }
  file { '/srv/conn3x-fixture/undef_p': content => $undef_p }
  file { '/srv/conn3x-fixture/undef_l': ensure => file, content => "[${undef_l}]" }
  file { '/srv/conn3x-fixture/port': content => "${port}" }
  if $enabled {
    file { '/srv/conn3x-fixture/enabled': content => 'on' }
  }
  file { '/srv/conn3x-fixture/mod': content => $mod }
  file { '/srv/conn3x-fixture/dotted': content => $dotted }
  file { '/srv/conn3x-fixture/dotted_missing': content => $dotted_missing }
  file { '/srv/conn3x-fixture/numbered': content => $numbered }
  file { '/srv/conn3x-fixture/numbered_colon': content => $numbered_colon }
  file { '/srv/conn3x-fixture/numbered_plus': content => $numbered_plus }
  file { '/srv/conn3x-fixture/numbered_big': content => $numbered_big }
  file { '/srv/conn3x-fixture/spaced': content => $spaced }
}

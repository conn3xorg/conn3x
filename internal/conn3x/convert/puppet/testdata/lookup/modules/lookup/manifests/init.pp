# Each file holds a value as Puppet resolves it on the node: set in
# common.yaml, set per node, unset so the default is used, and looked
# up with lookup(), with a default and without one.
class lookup (
  String $common = 'default common',
  String $node = 'default node',
  String $unset = 'default unset',
) {
  $extra = lookup('lookup::extra', String, 'first', 'extra default')
  $extra_undef = lookup('lookup::extra', undef, undef, 'extra default')
  $shared = lookup('lookup::shared')
  file { '/srv/conn3x-fixture/common': content => $common }
  file { '/srv/conn3x-fixture/node': content => $node }
  file { '/srv/conn3x-fixture/unset': content => $unset }
  file { '/srv/conn3x-fixture/extra': content => $extra }
  file { '/srv/conn3x-fixture/extra_undef': content => $extra_undef }
  file { '/srv/conn3x-fixture/shared': content => $shared }
}

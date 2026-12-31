# Puppet evaluates every assignment, so an unread lookup() it refuses
# still fails the catalog.
class lookup::unread_undef {
  $v = lookup('lookup::shared', undef)
  file { '/srv/conn3x-fixture/unread_undef': content => 'k' }
}

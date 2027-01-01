# Puppet evaluates every value of an array, so the lookup() after the
# fact fails though nothing reads $v.
class lookup::unread_fact {
  $v = [$facts['networking']['hostname'], lookup('lookup::nowhere')]
  file { '/srv/conn3x-fixture/unread_fact': content => 'k' }
}

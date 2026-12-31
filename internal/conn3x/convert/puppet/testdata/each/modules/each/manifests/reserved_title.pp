# A lambda parameter named like a variable Puppet reserves.
class each::reserved_title {
  ['a'].each |$title| {
    file { '/srv/conn3x-fixture/r': content => 'r' }
  }
}

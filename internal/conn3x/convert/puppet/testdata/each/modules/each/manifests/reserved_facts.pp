# A lambda parameter named like a variable Puppet reserves.
class each::reserved_facts {
  ['a'].each |$facts| {
    file { '/srv/conn3x-fixture/r': content => 'r' }
  }
}

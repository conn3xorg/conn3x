# A lambda parameter named like a variable Puppet reserves.
class each::reserved_server_facts {
  ['a'].each |$server_facts| {
    file { '/srv/conn3x-fixture/r': content => 'r' }
  }
}

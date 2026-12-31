# A lambda parameter named like a variable Puppet reserves.
class each::reserved_trusted {
  ['a'].each |$trusted| {
    file { '/srv/conn3x-fixture/r': content => 'r' }
  }
}

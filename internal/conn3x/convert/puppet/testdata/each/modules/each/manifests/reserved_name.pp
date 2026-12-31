# A lambda parameter named like a variable Puppet reserves.
class each::reserved_name {
  ['a'].each |$name| {
    file { '/srv/conn3x-fixture/r': content => 'r' }
  }
}

# An each in a branch on a fact.
class each::when {
  if $facts['os']['family'] == 'Debian' {
    ['b', 'a'].each |$x| {
      file { "/srv/conn3x-fixture/${x}": content => $x }
    }
  }
}

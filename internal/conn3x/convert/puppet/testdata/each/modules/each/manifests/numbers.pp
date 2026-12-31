# Items that are numbers interpolate as Puppet writes them.
class each::numbers {
  [10, 2].each |$x| {
    file { "/srv/conn3x-fixture/n${x}": content => "${x}" }
  }
}

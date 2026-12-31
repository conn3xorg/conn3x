# Over a Hiera value every node gets.
class each::common {
  lookup('each::common').each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}

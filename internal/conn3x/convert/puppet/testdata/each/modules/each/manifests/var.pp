# Over a variable that holds a literal array.
class each::var {
  $l = ['b', 'a']
  $l.each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}

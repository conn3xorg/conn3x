# The same title from two items is a duplicate declaration.
class each::dup {
  ['a', 'a'].each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}

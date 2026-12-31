# An item that isn't of the parameter's type fails the catalog.
class each::typed_bad {
  ['b', 'a'].each |Integer $x| {
    file { "/srv/conn3x-fixture/${x}": content => 'x' }
  }
}

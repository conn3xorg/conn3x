# An undef item interpolates as empty text.
class each::undef_item {
  ['a', undef].each |$x| {
    file { "/srv/conn3x-fixture/u${x}": content => "u${x}" }
  }
}

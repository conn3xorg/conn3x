# An each in an each runs the inner one for each outer item.
class each::nested {
  ['b', 'a'].each |$x| {
    ['2', '1'].each |$y| {
      file { "/srv/conn3x-fixture/${x}${y}": content => "${x}${y}" }
    }
  }
}

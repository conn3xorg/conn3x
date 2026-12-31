# A title that doesn't read the item repeats on the second item.
class each::dup_index {
  ['a', 'b'].each |$x| {
    file { '/srv/conn3x-fixture/same': content => $x }
  }
}

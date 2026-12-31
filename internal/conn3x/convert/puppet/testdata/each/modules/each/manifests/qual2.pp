# A variable the lambda assigns isn't the class's either.
class each::qual2 {
  $y = 'outer'
  ['item'].each |$x| {
    $y = 'inner'
    include each::qual2_class
  }
}

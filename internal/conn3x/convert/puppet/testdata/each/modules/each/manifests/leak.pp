# A variable the lambda assigns isn't seen after it.
class each::leak {
  ['a'].each |$x| {
    $y = 'inner'
  }
  file { '/srv/conn3x-fixture/y': content => "y=${y}" }
}

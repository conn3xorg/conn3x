# The lambda's $x isn't the class's: a qualified read, from the lambda,
# a class it includes or a defined type it declares, sees the class's.
class each::qual {
  $x = 'outer'
  ['item'].each |$x| {
    include each::qual_class
    each::qual_define { 'd': }
    file { '/srv/conn3x-fixture/self': content => $each::qual::x }
  }
}

# And without inheritance, for a parameter and an assignment.
class each::q_noown {
  ['item'].each |$x| {
    $y = 'lam'
    file { '/srv/conn3x-fixture/a': content => "${each::q_noown::x}-${each::q_noown::y}" }
  }
}

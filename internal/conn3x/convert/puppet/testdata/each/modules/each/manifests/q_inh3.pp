# The same for a variable the lambda assigns.
class each::q_inh3 inherits each::q_base {
  ['item'].each |$z| {
    $b = 'lam'
    file { '/srv/conn3x-fixture/a': content => "<${each::q_inh3::b}>" }
  }
}

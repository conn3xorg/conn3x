# A qualified read of a variable the class inherits, and doesn't set,
# finds the running lambda's; one the class sets finds the class's.
class each::q_inh inherits each::q_base {
  $own = 'own'
  ['item'].each |$b| {
    $own = 'lamown'
    file { '/srv/conn3x-fixture/a': content => "${b}-${each::q_inh::b}-${each::q_base::b}-${own}-${each::q_inh::own}" }
    include each::q_inh_class
  }
  file { '/srv/conn3x-fixture/c': content => "${b}-${own}" }
  ['i2'].each |$z| { file { '/srv/conn3x-fixture/e': content => "${b}-${z}" } }
}

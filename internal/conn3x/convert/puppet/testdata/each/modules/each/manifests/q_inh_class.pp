# Reads each::q_inh's $own, which it sets, while its lambda runs.
class each::q_inh_class inherits each::q_base {
  file { '/srv/conn3x-fixture/d': content => "${b}-${each::q_inh::own}" }
}

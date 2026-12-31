# Inherits two levels deep.
class inh::multi inherits inh::mid {
  file { '/srv/conn3x-fixture/multi': content => "${a} ${b} ${inh::base::a}" }
}

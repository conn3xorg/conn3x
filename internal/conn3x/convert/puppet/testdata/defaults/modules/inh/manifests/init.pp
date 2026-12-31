# Parameters that default to the params class's values, and its
# variables read qualified and not.
class inh (
  $mode = $inh::params::mode,
  $kind = $flavor,
) inherits inh::params {
  file { '/srv/conn3x-fixture/inh':
    mode    => $mode,
    content => "${kind} ${flavor} ${inh::params::both} ${both}",
  }
}

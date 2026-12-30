# No default: Puppet fails to compile where Hiera doesn't set it.
class lookup::strict (String $must) {
  file { '/srv/conn3x-fixture/must': content => $must }
}

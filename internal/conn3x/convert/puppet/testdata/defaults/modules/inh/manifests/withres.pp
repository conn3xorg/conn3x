# A parent with a resource of its own.
class inh::withres {
  file { '/srv/conn3x-fixture/withres': content => 'withres' }
}

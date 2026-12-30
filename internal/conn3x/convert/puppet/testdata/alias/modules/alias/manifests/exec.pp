# Whether a reference by the exec's namevar, not its title, finds it.
class alias::exec {
  exec { 'one': command => '/bin/true', creates => '/srv/conn3x-fixture/one' }
  notify { 'probe':
    require => Exec['/bin/true'],
  }
}

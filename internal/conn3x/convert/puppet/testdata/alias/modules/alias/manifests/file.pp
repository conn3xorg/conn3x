# Whether a reference by the file's namevar, not its title, finds it.
class alias::file {
  file { 'f': path => '/srv/conn3x-fixture/f', content => "f\n" }
  notify { 'probe':
    require => File['/srv/conn3x-fixture/f'],
  }
}

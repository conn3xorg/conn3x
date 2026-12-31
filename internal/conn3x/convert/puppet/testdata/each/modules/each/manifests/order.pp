# The lambda's resources go where the each is, between the ones around it.
class each::order {
  file { '/srv/conn3x-fixture/first': content => 'first' }
  ['b', 'a'].each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
    exec { "log-${x}": command => "/bin/sh -c 'echo ${x} >> /srv/conn3x-fixture/log'", unless => '/bin/false' }
  }
  file { '/srv/conn3x-fixture/last': content => 'last' }
}

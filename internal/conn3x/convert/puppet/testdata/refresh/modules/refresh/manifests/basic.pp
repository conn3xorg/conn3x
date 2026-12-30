# A file that changes refreshes a running service, which Puppet restarts
# at the service's own place in the order: before b starts.
class refresh::basic {
  file { '/srv/conn3x-fixture/a.conf':
    ensure  => file,
    content => "a\n",
    mode    => '0644',
    notify  => Service['a'],
  }
  service { 'a':
    ensure => running,
  }
  service { 'b':
    ensure  => running,
    require => Service['a'],
  }
}

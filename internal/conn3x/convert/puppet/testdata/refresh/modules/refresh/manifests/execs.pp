# refreshonly execs run when refreshed, at their place in the order, and
# a guard still skips one.
class refresh::execs {
  $log = '/srv/conn3x-fixture/log'
  file { '/srv/conn3x-fixture/e.conf':
    ensure  => file,
    content => "e\n",
    mode    => '0644',
    notify  => Exec['refreshed'],
  }
  exec { 'refreshed':
    command     => "/bin/echo refreshed >> ${log}",
    refreshonly => true,
  }
  exec { 'guarded':
    command     => "/bin/echo guarded >> ${log}",
    refreshonly => true,
    unless      => '/bin/test -e /srv/conn3x-fixture/skip',
    subscribe   => File['/srv/conn3x-fixture/e.conf'],
  }
  service { 'a':
    ensure  => running,
    require => Exec['refreshed'],
  }
}

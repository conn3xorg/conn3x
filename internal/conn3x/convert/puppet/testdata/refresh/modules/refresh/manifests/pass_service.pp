# Whether a refreshed service passes the refresh on to a.
class refresh::pass_service {
  file { '/srv/conn3x-fixture/service.conf':
    ensure  => file,
    content => "service\n",
    mode    => '0644',
  }
  ~> service { 'b': ensure => running }
  ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

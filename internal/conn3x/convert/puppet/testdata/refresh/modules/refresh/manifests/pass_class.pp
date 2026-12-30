# Whether a refreshed class passes the refresh on to a.
class refresh::pass_class {
  file { '/srv/conn3x-fixture/class.conf':
    ensure  => file,
    content => "class\n",
    mode    => '0644',
  }
  contain refresh::holder
  File['/srv/conn3x-fixture/class.conf'] ~> Class['refresh::holder'] ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

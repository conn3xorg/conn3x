# Whether a refreshed define passes the refresh on to a.
class refresh::pass_define {
  file { '/srv/conn3x-fixture/define.conf':
    ensure  => file,
    content => "define\n",
    mode    => '0644',
  }
  refresh::d { 'between': }
  File['/srv/conn3x-fixture/define.conf'] ~> Refresh::D['between'] ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

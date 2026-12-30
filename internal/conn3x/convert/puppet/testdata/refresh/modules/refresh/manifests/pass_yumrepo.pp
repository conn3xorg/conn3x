# Whether a refreshed yumrepo passes the refresh on to a.
class refresh::pass_yumrepo {
  file { '/srv/conn3x-fixture/yumrepo.conf':
    ensure  => file,
    content => "yumrepo\n",
    mode    => '0644',
  }
  ~> yumrepo { 'c3xpass': baseurl => 'https://c3x.invalid/el', descr => 'Conn3x fixture' }
  ~> service { 'a':
    ensure => running,
  }
}

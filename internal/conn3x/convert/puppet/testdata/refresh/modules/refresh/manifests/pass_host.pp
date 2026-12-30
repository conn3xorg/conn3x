# Whether a refreshed host passes the refresh on to a.
class refresh::pass_host {
  file { '/srv/conn3x-fixture/host.conf':
    ensure  => file,
    content => "host\n",
    mode    => '0644',
  }
  ~> host { 'c3x-pass': ip => '192.0.2.5' }
  ~> service { 'a':
    ensure => running,
  }
}

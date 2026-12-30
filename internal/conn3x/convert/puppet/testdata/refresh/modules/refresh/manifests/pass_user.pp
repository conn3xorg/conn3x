# Whether a refreshed user passes the refresh on to a.
class refresh::pass_user {
  file { '/srv/conn3x-fixture/user.conf':
    ensure  => file,
    content => "user\n",
    mode    => '0644',
  }
  ~> user { 'nobody': ensure => present }
  ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

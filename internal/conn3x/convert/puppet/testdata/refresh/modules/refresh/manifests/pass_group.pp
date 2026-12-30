# Whether a refreshed group passes the refresh on to a.
class refresh::pass_group {
  file { '/srv/conn3x-fixture/group.conf':
    ensure  => file,
    content => "group\n",
    mode    => '0644',
  }
  ~> group { 'daemon': ensure => present }
  ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

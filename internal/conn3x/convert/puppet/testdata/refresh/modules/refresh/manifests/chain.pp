# A refreshed package passes the refresh on: a changes when only the file
# did.
class refresh::chain {
  file { '/srv/conn3x-fixture/p.conf':
    ensure  => file,
    content => "p\n",
    mode    => '0644',
  }
  ~> package { 'coreutils':
    ensure => installed,
  }
  ~> service { 'a':
    ensure => running,
  }
}

# Whether a refreshed vcsrepo passes the refresh on to a.
class refresh::pass_vcsrepo {
  file { '/srv/conn3x-fixture/vcsrepo.conf':
    ensure  => file,
    content => "vcsrepo\n",
    mode    => '0644',
  }
  ~> vcsrepo { '/srv/conn3x-fixture/checkout': ensure => present, provider => git, source => 'file:///srv/conn3x-fixture/src.git' }
  ~> service { 'a':
    ensure => running,
  }
}

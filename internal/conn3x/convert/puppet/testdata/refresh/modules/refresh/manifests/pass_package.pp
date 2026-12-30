# Whether a refreshed package passes the refresh on to a.
class refresh::pass_package {
  file { '/srv/conn3x-fixture/package.conf':
    ensure  => file,
    content => "package\n",
    mode    => '0644',
  }
  ~> package { 'coreutils': ensure => installed }
  ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

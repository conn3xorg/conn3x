# The same through a class that contains the package.
class refresh::through {
  contain refresh::pkg
  file { '/srv/conn3x-fixture/t.conf':
    ensure  => file,
    content => "t\n",
    mode    => '0644',
  }
  ~> Class['refresh::pkg']
  ~> service { 'a':
    ensure => running,
  }
}

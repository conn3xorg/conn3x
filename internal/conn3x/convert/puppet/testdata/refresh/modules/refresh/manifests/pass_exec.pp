# Whether a refreshed exec passes the refresh on to a.
class refresh::pass_exec {
  file { '/srv/conn3x-fixture/exec.conf':
    ensure  => file,
    content => "exec\n",
    mode    => '0644',
  }
  ~> exec { 'between': command => '/bin/true', refreshonly => true }
  ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

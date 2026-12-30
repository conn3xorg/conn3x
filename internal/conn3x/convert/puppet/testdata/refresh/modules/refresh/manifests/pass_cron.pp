# Whether a refreshed cron passes the refresh on to a.
class refresh::pass_cron {
  file { '/srv/conn3x-fixture/cron.conf':
    ensure  => file,
    content => "cron\n",
    mode    => '0644',
  }
  ~> cron { 'c3x-pass': command => '/usr/bin/true', minute => 5 }
  ~> service { 'a':
    ensure => running,
  }
}

# Whether a refreshed apt::source passes the refresh on to a.
class refresh::pass_apt {
  file { '/srv/conn3x-fixture/apt.conf':
    ensure  => file,
    content => "apt\n",
    mode    => '0644',
  }
  ~> apt::source { 'c3xpass': location => 'https://c3x.invalid/debian', release => 'trixie', repos => 'main' }
  ~> service { 'a':
    ensure => running,
  }
}

class ctl::web {
  file { '/srv/conn3x-fixture/web':
    ensure  => file,
    content => "web\n",
  }
}

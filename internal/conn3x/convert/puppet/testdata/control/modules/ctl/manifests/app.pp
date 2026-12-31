class ctl::app {
  file { '/srv/conn3x-fixture/app':
    ensure  => file,
    content => "app\n",
  }
}

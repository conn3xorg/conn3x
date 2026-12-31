class ctl::hidden {
  file { '/srv/conn3x-fixture/hidden':
    ensure  => file,
    content => "hidden\n",
  }
}

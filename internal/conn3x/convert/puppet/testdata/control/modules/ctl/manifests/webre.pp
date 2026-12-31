class ctl::webre {
  file { '/srv/conn3x-fixture/webre':
    ensure  => file,
    content => "webre\n",
  }
}

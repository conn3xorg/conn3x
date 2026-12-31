class ctl::extra {
  file { '/srv/conn3x-fixture/extra':
    ensure  => file,
    content => "extra\n",
  }
}

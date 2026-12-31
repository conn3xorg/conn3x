class ctl::fallback {
  file { '/srv/conn3x-fixture/fallback':
    ensure  => file,
    content => "fallback\n",
  }
}

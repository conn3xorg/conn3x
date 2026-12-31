class ctl::top_a_b {
  file { '/srv/conn3x-fixture/top_a_b':
    ensure  => file,
    content => "top_a_b\n",
  }
}

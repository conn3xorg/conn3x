class ctl::top_a {
  file { '/srv/conn3x-fixture/top_a':
    ensure  => file,
    content => "top_a\n",
  }
}

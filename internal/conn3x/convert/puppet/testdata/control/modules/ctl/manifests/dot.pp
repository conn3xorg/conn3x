class ctl::dot {
  file { '/srv/conn3x-fixture/dot':
    ensure  => file,
    content => "dot\n",
  }
}

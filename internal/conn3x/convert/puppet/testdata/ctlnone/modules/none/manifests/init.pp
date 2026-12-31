class none {
  file { '/srv/conn3x-fixture/none':
    ensure  => file,
    content => "none\n",
  }
}

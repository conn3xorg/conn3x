class re::d {
  file { '/srv/conn3x-fixture/d':
    ensure  => file,
    content => "d\n",
  }
}

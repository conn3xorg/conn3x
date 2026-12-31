class re::f {
  file { '/srv/conn3x-fixture/f':
    ensure  => file,
    content => "f\n",
  }
}

class re::b {
  file { '/srv/conn3x-fixture/b':
    ensure  => file,
    content => "b\n",
  }
}

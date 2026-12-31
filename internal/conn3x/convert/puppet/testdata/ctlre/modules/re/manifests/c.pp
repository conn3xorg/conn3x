class re::c {
  file { '/srv/conn3x-fixture/c':
    ensure  => file,
    content => "c\n",
  }
}

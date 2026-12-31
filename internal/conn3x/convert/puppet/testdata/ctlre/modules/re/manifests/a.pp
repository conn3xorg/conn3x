class re::a {
  file { '/srv/conn3x-fixture/a':
    ensure  => file,
    content => "a\n",
  }
}

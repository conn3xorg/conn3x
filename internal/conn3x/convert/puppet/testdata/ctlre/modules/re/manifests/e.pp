class re::e {
  file { '/srv/conn3x-fixture/e':
    ensure  => file,
    content => "e\n",
  }
}

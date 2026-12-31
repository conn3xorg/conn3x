class role::early {
  file { '/srv/conn3x-fixture/early':
    ensure  => file,
    content => "site-modules early\n",
  }
}

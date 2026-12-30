class refresh::conf {
  file { '/srv/conn3x-fixture/c1.conf':
    ensure  => file,
    content => "c1\n",
    mode    => '0644',
  }
  file { '/srv/conn3x-fixture/c2.conf':
    ensure  => file,
    content => "c2\n",
    mode    => '0644',
  }
}

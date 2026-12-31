class role::web {
  file { '/srv/conn3x-fixture/web':
    ensure  => file,
    content => "site-modules web\n",
  }
}

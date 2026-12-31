class ctl::dbwide {
  file { '/srv/conn3x-fixture/dbwide':
    ensure  => file,
    content => "dbwide\n",
  }
}

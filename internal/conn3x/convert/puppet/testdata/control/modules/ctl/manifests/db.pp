class ctl::db {
  file { '/srv/conn3x-fixture/db':
    ensure  => file,
    content => "db\n",
  }
}

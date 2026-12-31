class ctl::top_z {
  file { '/srv/conn3x-fixture/top_z':
    ensure  => file,
    content => "top_z\n",
  }
}

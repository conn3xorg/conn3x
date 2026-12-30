# Whether a refreshed file passes the refresh on to a.
class refresh::pass_file {
  file { '/srv/conn3x-fixture/file.conf':
    ensure  => file,
    content => "file\n",
    mode    => '0644',
  }
  ~> file { '/srv/conn3x-fixture/file.other': ensure => file, content => "other\n", mode => '0644' }
  ~> Service['a']
  service { 'a':
    ensure => running,
  }
}

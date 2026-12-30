# A link where puppet.gen.sh left a directory.
class written::link_over_dir {
  file { '/srv/conn3x-fixture/link':
    ensure => link,
    target => '/etc/hostname',
  }
}

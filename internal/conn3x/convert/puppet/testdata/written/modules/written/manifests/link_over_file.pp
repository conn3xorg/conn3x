# A link where puppet.gen.sh left a regular file.
class written::link_over_file {
  file { '/srv/conn3x-fixture/link':
    ensure => link,
    target => '/etc/hostname',
  }
}

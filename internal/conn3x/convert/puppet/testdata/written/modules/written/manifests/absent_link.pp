# ensure => absent where puppet.gen.sh left a link.
class written::absent_link {
  file { '/srv/conn3x-fixture/f':
    ensure => absent,
  }
}

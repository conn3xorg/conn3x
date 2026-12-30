# ensure => absent where puppet.gen.sh left a directory.
class written::absent_dir {
  file { '/srv/conn3x-fixture/f':
    ensure => absent,
  }
}

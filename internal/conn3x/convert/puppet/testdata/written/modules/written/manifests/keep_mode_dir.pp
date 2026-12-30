# A directory, and no mode, where puppet.gen.sh left one with mode 0700.
class written::keep_mode_dir {
  file { '/srv/conn3x-fixture/f':
    ensure => directory,
  }
}

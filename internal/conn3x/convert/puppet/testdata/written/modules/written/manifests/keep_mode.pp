# New content, and no mode, for a file puppet.gen.sh left with mode 0600.
class written::keep_mode {
  file { '/srv/conn3x-fixture/f':
    content => "new\n",
  }
}

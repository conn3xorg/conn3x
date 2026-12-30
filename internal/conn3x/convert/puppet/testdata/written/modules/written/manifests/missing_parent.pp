# A directory whose parent is missing.
class written::missing_parent {
  file { '/srv/conn3x-fixture/no':
    ensure => directory,
  }
}

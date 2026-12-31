# A case on os.name, with two options on one branch and a default, and one
# on os.family whose default every recorded host takes.
class branches::case {
  case $facts['os']['name'] {
    'Rocky', 'AlmaLinux': {
      file { '/srv/conn3x-fixture/el': content => 'el' }
    }
    'debian': {
      file { '/srv/conn3x-fixture/debian': content => 'debian' }
    }
    default: {
      file { '/srv/conn3x-fixture/default': content => 'default' }
    }
  }
  case $facts['os']['family'] {
    default: {
      file { '/srv/conn3x-fixture/not_suse': content => 'not_suse' }
    }
    'Suse': {
      file { '/srv/conn3x-fixture/suse': content => 'suse' }
    }
  }
}

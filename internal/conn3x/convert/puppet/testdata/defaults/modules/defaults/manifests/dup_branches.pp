# Defaults for one attribute in two branches on facts both hosts may
# take.
class defaults::dup_branches {
  if $facts['os']['family'] == 'Debian' {
    File { mode => '0600' }
  }
  if $facts['os']['name'] == 'Debian' {
    File { mode => '0640' }
    file { '/srv/conn3x-fixture/dup': content => 'dup' }
  }
}

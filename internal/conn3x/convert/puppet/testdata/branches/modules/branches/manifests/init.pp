# Tests on os.family around whole resources; == compares text without
# regard to case.
class branches {
  $d = '/srv/conn3x-fixture'
  if $facts['os']['family'] == 'RedHat' {
    file { "${d}/redhat": content => 'redhat' }
  } elsif $facts['os']['family'] == 'debian' {
    file { "${d}/debian": content => 'debian' }
  } else {
    file { "${d}/other": content => 'other' }
  }
  file { "${d}/always": content => 'always' }
}

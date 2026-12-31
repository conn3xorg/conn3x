# os.release.major and os.architecture, which Facter spells its own way
# on Debian.
class branches::release {
  if $facts['os']['release']['major'] == '13' {
    file { '/srv/conn3x-fixture/major13': content => '13' }
  }
  if $facts['os']['release']['major'] == '10' {
    file { '/srv/conn3x-fixture/major10': content => '10' }
  }
  if $facts['os']['architecture'] == 'amd64' {
    file { '/srv/conn3x-fixture/amd64': content => 'amd64' }
  }
  if $facts['os']['architecture'] == 'x86_64' {
    file { '/srv/conn3x-fixture/x86_64': content => 'x86_64' }
  }
}

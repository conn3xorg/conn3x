# and, or, !, != and in on facts, unless, and $::facts.
class branches::ops {
  if $facts['os']['family'] != 'Debian' and $facts['os']['name'] in ['rocky', 'Fedora'] {
    file { '/srv/conn3x-fixture/and': content => 'and' }
  }
  if !($facts['os']['family'] == 'RedHat') or $::facts['os']['release']['major'] == '10' {
    file { '/srv/conn3x-fixture/or': content => 'or' }
  }
  unless $facts['os']['name'] == 'Debian' {
    file { '/srv/conn3x-fixture/unless': content => 'unless' }
  }
}

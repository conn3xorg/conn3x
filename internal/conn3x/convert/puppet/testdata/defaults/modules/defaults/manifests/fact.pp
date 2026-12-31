# Defaults in a branch on a fact, and a file outside it.
class defaults::fact {
  $d = '/srv/conn3x-fixture'
  if $facts['os']['family'] == 'Debian' {
    File { mode => '0600' }
    file { "${d}/inside": content => 'inside' }
  }
  file { "${d}/outside": content => 'outside' }
}

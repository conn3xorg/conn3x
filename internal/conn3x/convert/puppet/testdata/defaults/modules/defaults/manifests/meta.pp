# A default require orders every file after Exec[setup], but the one
# that sets require itself.
class defaults::meta {
  $d = '/srv/conn3x-fixture'
  File { require => Exec['setup'] }
  file { "${d}/a": content => 'a' }
  file { "${d}/c": content => 'c', require => Exec['early'] }
  exec { 'early': command => "/bin/sh -c 'echo early >> ${d}/log'", creates => "${d}/never" }
  exec { 'setup': command => "/bin/sh -c 'echo setup >> ${d}/log'", creates => "${d}/never" }
}

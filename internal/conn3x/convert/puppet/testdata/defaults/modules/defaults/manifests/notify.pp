# A default notify refreshes the exec, after the file.
class defaults::notify {
  $d = '/srv/conn3x-fixture'
  File { notify => Exec['refresh'] }
  exec { 'refresh': command => "/bin/sh -c 'echo refreshed >> ${d}/log'", refreshonly => true }
  file { "${d}/n": content => 'n' }
}

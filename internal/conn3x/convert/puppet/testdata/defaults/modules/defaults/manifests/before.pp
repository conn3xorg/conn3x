# A default before puts the file ahead of an exec declared first.
class defaults::before {
  $d = '/srv/conn3x-fixture'
  exec { 'last': command => "/bin/sh -c 'echo last >> ${d}/log'", creates => "${d}/never" }
  File { before => Exec['last'] }
  file { "${d}/b": content => 'b' }
}

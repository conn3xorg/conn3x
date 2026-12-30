class dupes::exec {
  exec { 'one': command => '/bin/true', creates => '/' }
  exec { 'two': command => '/bin/true', creates => '/' }
}

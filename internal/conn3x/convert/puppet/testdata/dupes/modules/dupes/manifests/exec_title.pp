# One exec's command is another's title.
class dupes::exec_title {
  exec { 'one': command => '/bin/true', creates => '/' }
  exec { '/bin/true': creates => '/' }
}

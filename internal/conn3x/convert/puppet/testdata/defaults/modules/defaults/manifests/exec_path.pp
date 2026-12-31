# A default path lets an exec's command be unqualified.
class defaults::exec_path {
  Exec { path => ['/usr/bin', '/bin'] }
  exec { 'touch /srv/conn3x-fixture/touched': creates => '/srv/conn3x-fixture/touched' }
}

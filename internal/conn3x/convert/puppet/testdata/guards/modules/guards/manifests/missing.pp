# A guard that exits 127, as for a program that isn't there, fails the
# resource, whether it's an unless or an onlyif.
class guards::missing {
  $log = '/srv/conn3x-fixture/log'
  exec { 'unless_127': command => "/bin/echo unless_127 >> ${log}", unless => '/bin/sh -c "exit 127"' }
  exec { 'onlyif_127':
    command => "/bin/echo onlyif_127 >> ${log}",
    creates => '/srv/conn3x-fixture/missing',
    onlyif  => '/bin/sh -c "exit 127"',
  }
}

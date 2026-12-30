# Each guard logs that it ran: Puppet checks creates, then each unless,
# then each onlyif, and stops at the first that skips the command.
class guards::order {
  $log = '/srv/conn3x-fixture/log'
  exec { 'order':
    command => "/bin/echo order >> ${log}",
    creates => '/srv/conn3x-fixture/missing',
    unless  => ["/bin/sh -c 'echo guard u1 >> ${log}; exit 1'", "/bin/sh -c 'echo guard u2 >> ${log}; exit 1'"],
    onlyif  => ["/bin/sh -c 'echo guard o1 >> ${log}'", "/bin/sh -c 'echo guard o2 >> ${log}; exit 1'", "/bin/sh -c 'echo guard o3 >> ${log}'"],
  }
  exec { 'created':
    command => "/bin/echo created >> ${log}",
    creates => '/srv/conn3x-fixture/there',
    unless  => "/bin/sh -c 'echo guard created >> ${log}; exit 1'",
  }
}

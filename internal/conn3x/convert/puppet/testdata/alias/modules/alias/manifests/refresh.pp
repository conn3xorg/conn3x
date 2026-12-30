# An exec titled with another's command: a refresh of Exec[that title]
# reaches the titled one, or the other, or the catalog is refused.
class alias::refresh {
  $log = '/srv/conn3x-fixture/log'
  file { '/srv/conn3x-fixture/x':
    ensure  => file,
    content => "x\n",
    mode    => '0644',
  }
  exec { 'one':
    command     => "/bin/echo one >> ${log}",
    refreshonly => true,
  }
  exec { "/bin/echo one >> ${log}":
    command   => "/bin/echo titled >> ${log}",
    creates   => '/srv/conn3x-fixture/done',
    subscribe => File['/srv/conn3x-fixture/x'],
  }
}

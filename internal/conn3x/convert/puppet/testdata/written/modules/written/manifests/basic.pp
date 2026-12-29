# Each ensure form, with and without owner, group and mode, a source from
# the module's files/, and validate_cmd. The files with no mode settle the
# mode Puppet gives a new file, and searched the mode it gives a directory
# whose mode has read bits without search ones.
class written::basic {
  file { '/srv/conn3x-fixture':
    ensure => directory,
  }
  file { '/srv/conn3x-fixture/d':
    ensure => directory,
    owner  => 'nobody',
    group  => 'daemon',
    mode   => '0750',
  }
  file { '/srv/conn3x-fixture/searched':
    ensure => directory,
    mode   => '0640',
  }
  file { '/srv/conn3x-fixture/d/plain':
    ensure  => file,
    content => "hello\n",
  }
  file { '/srv/conn3x-fixture/d/present':
    ensure  => present,
    content => 'no newline',
    mode    => '640',
  }
  file { 'by path':
    path    => '/srv/conn3x-fixture/d/by-path',
    content => "x\n",
    owner   => 'nobody',
    mode    => '0600',
  }
  file { '/srv/conn3x-fixture/d/motd':
    source => 'puppet:///modules/written/motd',
  }
  file { '/srv/conn3x-fixture/d/app.conf':
    ensure => file,
    source => 'puppet:///modules/written/sub/app.conf',
    group  => 'daemon',
    mode   => '0640',
  }
  file { '/srv/conn3x-fixture/d/checked':
    content      => "ok\n",
    validate_cmd => '/usr/bin/grep -qx ok %',
  }
  file { '/srv/conn3x-fixture/plain-link':
    ensure => link,
    target => '/srv/conn3x-fixture/d/plain',
  }
  file { '/srv/conn3x-fixture/relative':
    ensure => link,
    target => 'd/plain',
  }
  file { '/srv/conn3x-fixture/gone':
    ensure => absent,
  }
}

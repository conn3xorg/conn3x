# Three notifiers, by notify, subscribe and ~>, and one restart however
# many of them change.
class refresh::many {
  file { '/srv/conn3x-fixture/1.conf':
    ensure  => file,
    content => "1\n",
    mode    => '0644',
    notify  => Service['a'],
  }
  file { '/srv/conn3x-fixture/2.conf':
    ensure  => file,
    content => "2\n",
    mode    => '0644',
  }
  file { '/srv/conn3x-fixture/3.conf':
    ensure  => file,
    content => "3\n",
    mode    => '0644',
  }
  service { 'a':
    ensure    => running,
    subscribe => File['/srv/conn3x-fixture/2.conf'],
  }
  File['/srv/conn3x-fixture/3.conf'] ~> Service['a']
}

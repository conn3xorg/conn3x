# An exec without refreshonly runs when its guard says to, and again
# when it's refreshed.
class refresh::again {
  file { '/srv/conn3x-fixture/p.conf':
    ensure  => file,
    content => "p\n",
    mode    => '0644',
  }
  ~> exec { 'plain':
    command => '/bin/echo plain >> /srv/conn3x-fixture/log',
    creates => '/srv/conn3x-fixture/missing',
  }
}

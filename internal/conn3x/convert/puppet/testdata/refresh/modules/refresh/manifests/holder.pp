class refresh::holder {
  file { '/srv/conn3x-fixture/held':
    ensure  => file,
    content => "held\n",
    mode    => '0644',
  }
}

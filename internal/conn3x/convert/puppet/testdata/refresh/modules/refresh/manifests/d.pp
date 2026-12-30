define refresh::d {
  file { "/srv/conn3x-fixture/${title}.d":
    ensure  => file,
    content => "d\n",
    mode    => '0644',
  }
}

# A refresh of a class reaches what it contains, and not a class it only
# includes.
class refresh::klass {
  file { '/srv/conn3x-fixture/k.conf':
    ensure  => file,
    content => "k\n",
    mode    => '0644',
  }
  contain refresh::inner
  File['/srv/conn3x-fixture/k.conf'] ~> Class['refresh::inner']
}

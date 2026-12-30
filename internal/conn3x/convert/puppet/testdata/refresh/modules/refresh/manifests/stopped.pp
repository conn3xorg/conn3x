# A refresh of a service Puppet keeps stopped, and of one it neither
# starts nor stops.
class refresh::stopped {
  file { '/srv/conn3x-fixture/b.conf':
    ensure  => file,
    content => "b\n",
    mode    => '0644',
    notify  => [Service['b'], Service['c']],
  }
  service { 'b':
    ensure => stopped,
  }
  service { 'c': }
}

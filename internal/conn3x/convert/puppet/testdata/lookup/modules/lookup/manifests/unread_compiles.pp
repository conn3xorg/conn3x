# Unread values the converter doesn't read, which Puppet compiles: the
# class still converts.
class lookup::unread_compiles {
  $v = lookup('lookup::port', Integer)
  $w = $facts['networking']['hostname']
  file { '/srv/conn3x-fixture/unread_compiles': content => 'k' }
}

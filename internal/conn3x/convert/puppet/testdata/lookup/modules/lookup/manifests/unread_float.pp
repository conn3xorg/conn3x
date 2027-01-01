# lookup::port is an Integer, which Puppet doesn't take as a Float.
class lookup::unread_float {
  $v = lookup('lookup::port', Float)
  file { '/srv/conn3x-fixture/unread_float': content => 'k' }
}

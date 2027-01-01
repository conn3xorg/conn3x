# lookup::port is set, and the default isn't an Integer.
class lookup::unread_found_default {
  $v = lookup('lookup::port', Integer, 'first', 'x')
  file { '/srv/conn3x-fixture/unread_found_default': content => 'k' }
}

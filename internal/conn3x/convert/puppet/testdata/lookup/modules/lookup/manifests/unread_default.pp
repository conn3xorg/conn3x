# No level sets lookup::nowhere, and the default isn't an Integer.
class lookup::unread_default {
  $v = lookup('lookup::nowhere', Integer, 'first', 'x')
  file { '/srv/conn3x-fixture/unread_default': content => 'k' }
}

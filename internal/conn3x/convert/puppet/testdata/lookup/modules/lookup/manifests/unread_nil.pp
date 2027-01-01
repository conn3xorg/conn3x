# lookup::undef_p is ~, which isn't an Integer.
class lookup::unread_nil {
  $v = lookup('lookup::undef_p', Integer)
  file { '/srv/conn3x-fixture/unread_nil': content => 'k' }
}

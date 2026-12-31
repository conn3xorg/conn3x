# lookup::shared is text, not an Integer, so Puppet fails to compile the
# catalog though nothing reads $v.
class lookup::unread_typed {
  $v = lookup('lookup::shared', Integer)
  file { '/srv/conn3x-fixture/unread_typed': content => 'k' }
}

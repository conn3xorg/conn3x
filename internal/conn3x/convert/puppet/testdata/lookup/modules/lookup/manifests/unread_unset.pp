# No level sets the key and there's no default, so Puppet fails to compile
# the catalog though nothing reads $v.
class lookup::unread_unset {
  $v = lookup('lookup::nowhere')
  file { '/srv/conn3x-fixture/unread_unset': content => 'k' }
}

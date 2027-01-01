# Only db1's and web1's levels set lookup::node, and there's no default,
# so Puppet fails to compile app1's catalog though nothing reads $v.
class lookup::unread_host {
  $v = lookup('lookup::node')
  file { '/srv/conn3x-fixture/unread_host': content => 'k' }
}

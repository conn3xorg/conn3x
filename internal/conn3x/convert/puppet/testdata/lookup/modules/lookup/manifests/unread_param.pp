# Puppet evaluates a class parameter's default where Hiera doesn't set
# the parameter, read or not: no level sets lookup::nowhere, so it fails.
class lookup::unread_param ($q = lookup('lookup::nowhere')) {
  file { '/srv/conn3x-fixture/unread_param': content => 'k' }
}

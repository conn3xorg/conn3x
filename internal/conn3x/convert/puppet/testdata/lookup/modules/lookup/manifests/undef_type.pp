# Puppet refuses undef as the data type or the merge without a default.
class lookup::undef_type {
  file { '/srv/conn3x-fixture/undef_type': content => lookup('lookup::shared', undef) }
}

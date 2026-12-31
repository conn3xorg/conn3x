# Puppet refuses undef as the data type or the merge without a default.
class lookup::undef_both {
  file { '/srv/conn3x-fixture/undef_both': content => lookup('lookup::shared', undef, undef) }
}

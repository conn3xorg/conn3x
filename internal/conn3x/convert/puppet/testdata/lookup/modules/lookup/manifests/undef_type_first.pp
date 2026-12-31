# Puppet refuses undef as the data type or the merge without a default.
class lookup::undef_type_first {
  file { '/srv/conn3x-fixture/undef_type_first': content => lookup('lookup::shared', undef, 'first') }
}

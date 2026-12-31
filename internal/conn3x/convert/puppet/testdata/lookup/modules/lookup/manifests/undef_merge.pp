# Puppet refuses undef as the data type or the merge without a default.
class lookup::undef_merge {
  file { '/srv/conn3x-fixture/undef_merge': content => lookup('lookup::shared', String, undef) }
}

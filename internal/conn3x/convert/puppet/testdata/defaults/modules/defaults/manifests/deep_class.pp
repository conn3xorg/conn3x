# The same through a class { } and a require.
class defaults::deep_class {
  if $facts['os']['family'] == 'Debian' {
    include defaults::deep_cr
  }
  include defaults::inner
}

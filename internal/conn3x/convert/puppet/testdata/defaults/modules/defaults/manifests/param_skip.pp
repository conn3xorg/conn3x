# The same with the class in a branch on a fact.
class defaults::param_skip {
  if $facts['os']['family'] == 'Debian' {
    include defaults::param_a
  }
  include defaults::inner
}

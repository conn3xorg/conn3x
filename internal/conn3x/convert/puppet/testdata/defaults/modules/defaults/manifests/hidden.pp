# defaults::inner declared first in a branch on a fact, after defaults.
class defaults::hidden {
  if $facts['os']['family'] == 'Debian' {
    include defaults::hidden_a
  }
  include defaults::inner
}

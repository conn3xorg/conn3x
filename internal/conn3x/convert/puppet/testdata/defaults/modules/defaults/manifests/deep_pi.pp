# defaults::inner declared first in a branch on a fact by a class whose
# parent sets defaults.
class defaults::deep_pi {
  if $facts['os']['family'] == 'Debian' {
    include defaults::deep_pc
  }
  include defaults::inner
}

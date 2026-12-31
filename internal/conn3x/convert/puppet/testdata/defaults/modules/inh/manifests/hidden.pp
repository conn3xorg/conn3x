# The params class declared first in a branch on a fact.
class inh::hidden {
  if $facts['os']['family'] == 'Debian' {
    include inh::reach_a
  }
  include inh::kid
}

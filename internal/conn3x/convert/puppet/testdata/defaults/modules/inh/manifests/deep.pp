# The params class declared first two classes into a branch on a fact.
class inh::deep {
  if $facts['os']['family'] == 'Debian' {
    include inh::deep_z
  }
  include inh::kid
}

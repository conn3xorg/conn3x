# defaults::inner declared first two classes into a branch on a fact.
class defaults::deep {
  if $facts['os']['family'] == 'Debian' {
    include defaults::deep_r
  }
  include defaults::inner
}

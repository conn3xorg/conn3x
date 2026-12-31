# defaults::inner declared first through a defined type's instance a
# class in a branch on a fact declares.
class defaults::deep_rd {
  if $facts['os']['family'] == 'Debian' {
    include defaults::deep_rdr
  }
  include defaults::inner
}

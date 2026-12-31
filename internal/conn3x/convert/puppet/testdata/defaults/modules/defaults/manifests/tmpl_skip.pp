# A template in a class left for review, in a branch on a fact, declares
# a class that sets defaults and includes defaults::inner.
class defaults::tmpl_skip {
  if $facts['os']['family'] == 'Debian' {
    include defaults::tmpl_sr
  }
  include defaults::inner
}

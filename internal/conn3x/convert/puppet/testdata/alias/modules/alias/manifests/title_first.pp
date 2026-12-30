# The same, the package titled b declared first.
class alias::title_first {
  package { 'c3xalias-b': name => 'c3xalias-zzz' }
  package { 'c3xalias-a': name => 'c3xalias-b' }
  notify { 'n': before => Package['c3xalias-b'] }
}

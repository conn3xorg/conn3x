# A package named b, declared before the package titled b: a reference to
# Package['b'] reaches the title.
class alias::name_first {
  package { 'c3xalias-a': name => 'c3xalias-b' }
  package { 'c3xalias-b': name => 'c3xalias-zzz' }
  notify { 'n': before => Package['c3xalias-b'] }
}

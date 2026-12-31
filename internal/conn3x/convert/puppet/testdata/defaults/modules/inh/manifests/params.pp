# A params class: assignments, and a branch on a fact.
class inh::params {
  $mode = '0640'
  case $facts['os']['family'] {
    'Debian': { $flavor = 'deb' }
    default: { $flavor = 'other' }
  }
  $both = "${mode}-${flavor}"
}

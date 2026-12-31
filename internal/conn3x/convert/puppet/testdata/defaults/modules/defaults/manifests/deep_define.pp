# The same through defined types' instances.
class defaults::deep_define {
  if $facts['os']['family'] == 'Debian' {
    defaults::deep_d { 'i': }
  }
  defaults::deep_e { 'j': }
}

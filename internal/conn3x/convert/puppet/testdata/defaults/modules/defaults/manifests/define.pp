# The class's defaults and a defined type's instances it declares.
class defaults::define {
  File { mode => '0600' }
  defaults::site { 'site': }
  defaults::own_site { 'own_site': }
}

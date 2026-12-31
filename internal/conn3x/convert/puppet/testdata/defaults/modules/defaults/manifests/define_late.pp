# The class's defaults after the defined type's instance it declares.
class defaults::define_late {
  defaults::site { 'late': }
  File { mode => '0600' }
}

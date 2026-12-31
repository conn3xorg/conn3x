# Another class reads the params class's variables through the class
# that inherits it.
class inh::reader {
  include inh
  file { '/srv/conn3x-fixture/reader': content => "${inh::flavor} ${inh::mode}" }
}

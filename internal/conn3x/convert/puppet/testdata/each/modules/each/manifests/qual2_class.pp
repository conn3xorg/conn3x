# Reads each::qual2's $y by its qualified name.
class each::qual2_class {
  file { '/srv/conn3x-fixture/class': content => $each::qual2::y }
}

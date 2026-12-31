# Reads each::qual's $x by its qualified name.
class each::qual_class {
  file { '/srv/conn3x-fixture/class': content => $each::qual::x }
}

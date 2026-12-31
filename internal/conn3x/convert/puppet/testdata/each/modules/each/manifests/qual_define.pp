# Reads each::qual's $x by its qualified name.
define each::qual_define {
  file { '/srv/conn3x-fixture/define': content => $each::qual::x }
}

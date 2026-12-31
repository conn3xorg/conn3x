# The lambda reads the class's variables.
class each::outer {
  $d = '/srv/conn3x-fixture'
  ['b', 'a'].each |$x| {
    file { "${d}/${x}": content => $x }
  }
}

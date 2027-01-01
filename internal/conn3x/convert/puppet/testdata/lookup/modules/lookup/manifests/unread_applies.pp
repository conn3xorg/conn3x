# Unread lookup()s whose values are of their data types, or whose
# defaults are, and an array with a fact and a lookup() Hiera sets:
# Puppet compiles them, and the class still converts.
class lookup::unread_applies {
  $a = lookup('lookup::port', Numeric)
  $b = lookup('lookup::enabled', Boolean)
  $c = lookup('lookup::nowhere', Integer, 'first', 5)
  $d = lookup('lookup::nowhere', Float, 'first', 1.5)
  $e = [$facts['networking']['hostname'], lookup('lookup::shared')]
  file { '/srv/conn3x-fixture/unread_applies': content => 'k' }
}

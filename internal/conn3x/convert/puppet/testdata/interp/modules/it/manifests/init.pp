# Looks up, in a class with variables of its own, what reads them.
class it {
  $v = 'cv'
  file { '/srv/conn3x-fixture/scl': content => lookup('scl') }
  file { '/srv/conn3x-fixture/sclq': content => lookup('sclq') }
  file { '/srv/conn3x-fixture/sclv': content => lookup('sclv') }
}

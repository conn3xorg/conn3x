# And for a guard that isn't.
class guards::unqualified_guard {
  exec { '/bin/echo guard >> /srv/conn3x-fixture/log': unless => 'false' }
}

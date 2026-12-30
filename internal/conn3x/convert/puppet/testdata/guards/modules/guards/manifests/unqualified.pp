# Without path, Puppet refuses the catalog for a command that isn't
# fully qualified.
class guards::unqualified {
  exec { '/bin/echo before >> /srv/conn3x-fixture/log': creates => '/srv/conn3x-fixture/missing' }
  exec { 'echo unqualified >> /srv/conn3x-fixture/log': creates => '/srv/conn3x-fixture/missing' }
}

# A Boolean parameter's default is text: Puppet refuses the catalog.
class templates::baddefault {
  file { '/srv/conn3x-fixture/baddefault': content => epp('templates/baddefault.epp') }
}

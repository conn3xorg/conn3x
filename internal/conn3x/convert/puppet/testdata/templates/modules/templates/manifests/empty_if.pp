# The template has an if with nothing in it: Puppet refuses it as having
# no effect, and the catalog.
class templates::empty_if {
  file { '/srv/conn3x-fixture/empty_if': content => epp('templates/empty_if.epp') }
}

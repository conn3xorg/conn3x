# The template's tag declares $name with no default, and epp() doesn't
# pass it: Puppet refuses the catalog.
class templates::missing {
  file { '/srv/conn3x-fixture/missing': content => epp('templates/tag.epp', {}) }
}

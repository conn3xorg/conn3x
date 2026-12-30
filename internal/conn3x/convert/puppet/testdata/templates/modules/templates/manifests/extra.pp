# epp() passes $colour, which the template's tag doesn't declare: Puppet
# refuses the catalog.
class templates::extra {
  file { '/srv/conn3x-fixture/extra': content => epp('templates/tag.epp', { 'name' => 'x', 'colour' => 'red' }) }
}

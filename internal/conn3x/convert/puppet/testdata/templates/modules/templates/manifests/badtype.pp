# epp() passes text for an Integer parameter: Puppet refuses the catalog.
class templates::badtype {
  file { '/srv/conn3x-fixture/badtype': content => epp('templates/types.epp', { 'o' => undef, 'u' => undef, 'i' => 'x', 'n' => 1, 'h' => {}, 'a' => 1, 'l' => [] }) }
}

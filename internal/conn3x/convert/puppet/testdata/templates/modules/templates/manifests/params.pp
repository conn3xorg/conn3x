# A parameter tag with types and defaults, one passed, one taken from
# its default, one whose default reads another, and a class parameter
# Hiera sets, read by its qualified name and passed in.
class templates::params (
  Integer $port = 80,
) {
  $local = 'not seen by the template'
  file { '/srv/conn3x-fixture/params':
    content => epp('templates/params.epp', { 'name' => 'web', 'port' => $port }),
  }
  file { '/srv/conn3x-fixture/defaults':
    content => epp('templates/params.epp', { 'name' => 'db' }),
  }
}

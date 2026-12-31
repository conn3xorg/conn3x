# A default: body reaches the other bodies of its declaration, and no
# other.
class defaults::block {
  $d = '/srv/conn3x-fixture'
  file {
    default: mode => '0600', content => 'default';
    "${d}/b1": ;
    "${d}/b2": mode => '0640';
  }
  file { "${d}/b3": content => 'b3' }
}

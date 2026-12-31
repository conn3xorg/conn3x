# A default: body after the titles it reaches.
class defaults::block_last {
  $d = '/srv/conn3x-fixture'
  file {
    "${d}/l1": ;
    default: mode => '0600', content => 'last';
  }
}

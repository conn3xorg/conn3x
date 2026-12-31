# A default: body and a type's defaults, for one attribute.
class defaults::block_both {
  $d = '/srv/conn3x-fixture'
  File { mode => '0640', owner => 'nobody' }
  file {
    default: mode => '0600';
    "${d}/both": content => 'both';
  }
}

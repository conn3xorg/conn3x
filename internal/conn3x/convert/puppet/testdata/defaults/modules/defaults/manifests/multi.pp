# Two defaults for one type, setting different attributes.
class defaults::multi {
  File { mode => '0600' }
  File { owner => 'nobody' }
  file { '/srv/conn3x-fixture/multi': content => 'multi' }
}

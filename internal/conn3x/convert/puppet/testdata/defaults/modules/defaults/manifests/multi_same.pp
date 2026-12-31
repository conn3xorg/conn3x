# Two defaults for one type, setting the same attribute.
class defaults::multi_same {
  File { mode => '0600' }
  File { mode => '0640' }
  file { '/srv/conn3x-fixture/multi_same': content => 'multi_same' }
}

class defaults::late_b {
  file { '/srv/conn3x-fixture/late_b': content => 'late_b' }
  defaults::site { 'late_site': }
}

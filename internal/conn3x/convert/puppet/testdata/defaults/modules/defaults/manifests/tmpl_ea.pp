class defaults::tmpl_ea {
  File { mode => '0600' }
  file { '/srv/conn3x-fixture/tmpl_epp': content => inline_epp('<% include defaults::inner %>e') }
}

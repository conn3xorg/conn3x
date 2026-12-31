class defaults::tmpl_fa {
  File { mode => '0600' }
  file { '/srv/conn3x-fixture/tmpl_erb': content => template('defaults/inc.erb') }
  file { '/srv/conn3x-fixture/tmpl_eppf': content => epp('defaults/inc.epp') }
}

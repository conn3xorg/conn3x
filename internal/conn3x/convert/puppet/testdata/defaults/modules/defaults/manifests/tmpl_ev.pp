class defaults::tmpl_ev {
  File { mode => '0600' }
  $l = ['x', 'y']
  file { '/srv/conn3x-fixture/tmpl_evalloop': content => template('defaults/evalloop.erb') }
}

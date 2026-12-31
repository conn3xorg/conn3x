class defaults::tmpl_cl {
  File { mode => '0600' }
  file { '/srv/conn3x-fixture/tmpl_call': content => template('defaults/call.erb') }
}

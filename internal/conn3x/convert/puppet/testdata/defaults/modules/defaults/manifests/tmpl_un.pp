class defaults::tmpl_un {
  File { mode => '0600' }
  file { '/srv/conn3x-fixture/tmpl_unset': content => template('defaults/unset.erb') }
}

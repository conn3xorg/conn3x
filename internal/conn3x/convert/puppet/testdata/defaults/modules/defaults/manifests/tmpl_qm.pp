class defaults::tmpl_qm {
  File { mode => '0600' }
  file { '/srv/conn3x-fixture/tmpl_qmark': content => template('defaults/qmark.erb') }
}

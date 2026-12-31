class defaults::tmpl_jn {
  File { mode => '0600' }
  $l = ['a', 'b']
  file { '/srv/conn3x-fixture/tmpl_join': content => template('defaults/join.erb') }
}

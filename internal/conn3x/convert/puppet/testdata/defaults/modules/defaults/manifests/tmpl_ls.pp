class defaults::tmpl_ls {
  File { mode => '0600' }
  $l = ['a', 'b']
  file { '/srv/conn3x-fixture/tmpl_list': content => epp('defaults/list.epp') }
}

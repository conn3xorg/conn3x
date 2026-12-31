class defaults::tmpl_sr {
  file { '/srv/conn3x-fixture/tmpl_skip': content => inline_template("<% scope.call_function('include', ['defaults::hidden_a']) %>s") }
}

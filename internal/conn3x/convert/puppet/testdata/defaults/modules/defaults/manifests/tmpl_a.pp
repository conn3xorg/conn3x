# A template that includes defaults::inner, under the class's defaults.
class defaults::tmpl_a {
  File { mode => '0600' }
  file { '/srv/conn3x-fixture/tmpl': content => inline_template("<% scope.call_function('include', ['defaults::inner']) %>t") }
}

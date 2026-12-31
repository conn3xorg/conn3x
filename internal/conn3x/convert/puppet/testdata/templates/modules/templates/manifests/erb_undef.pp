# What a template() prints for undef, by each way it reads a variable.
class templates::erb_undef {
  $nothing = undef
  file { '/srv/conn3x-fixture/erb_undef': content => template('templates/erb_undef.erb') }
}

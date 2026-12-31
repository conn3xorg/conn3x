# What a template() reads by @x, scope[] and scope.lookupvar: the local
# variables of the class that calls it, which an EPP template doesn't
# see, a parameter Hiera sets on web1 alone, another class's variable by
# its qualified name, and [] reads of a hash's key or a list's item, from
# the end too, or past it.
class templates::erb_vars (
  String $motd = 'the default motd',
) {
  include templates::erb_src
  $local = 'set in the class'
  $h = { 'k' => 'v', 'n' => 3 }
  $l = ['first', 'mid', 'last']
  file { '/srv/conn3x-fixture/erb_vars': content => template('templates/erb_vars.erb') }
}

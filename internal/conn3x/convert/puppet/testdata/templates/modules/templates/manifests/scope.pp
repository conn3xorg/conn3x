# The template reads $local, which the class sets: Puppet doesn't let a
# template see the local variables of the class that calls it, and
# refuses the catalog.
class templates::scope {
  $local = 'set in the class'
  file { '/srv/conn3x-fixture/scope': content => epp('templates/scope.epp') }
}

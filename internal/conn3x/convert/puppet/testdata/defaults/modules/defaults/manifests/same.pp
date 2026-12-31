# Resource defaults reach the class's resources declared after them, not
# the one before; an attribute a resource sets, even to undef, wins.
class defaults::same {
  $d = '/srv/conn3x-fixture'
  file { "${d}/before": content => 'before' }
  File { mode => '0600', owner => 'nobody' }
  file { "${d}/after": content => 'after' }
  file { "${d}/own": content => 'own', mode => '0640' }
  file { "${d}/undef": content => 'undef', mode => undef }
}

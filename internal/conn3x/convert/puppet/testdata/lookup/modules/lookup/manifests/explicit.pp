# A value given by class { } beats Hiera's.
class lookup::explicit {
  class { 'lookup': node => 'given by class { }' }
}

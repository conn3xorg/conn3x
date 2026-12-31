# Typed hash parameters.
class each::index_hash {
  { 'b' => 1 }.each |String $k, Integer $v| {
    file { "/srv/conn3x-fixture/${k}": content => "${v}" }
  }
}

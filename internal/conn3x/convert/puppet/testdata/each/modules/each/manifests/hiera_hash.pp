# Over a Hiera hash, in the order its YAML lists the keys.
class each::hiera_hash {
  lookup('each::hh').each |$k, $v| {
    file { "/srv/conn3x-fixture/${k}": content => "${v}" }
  }
}

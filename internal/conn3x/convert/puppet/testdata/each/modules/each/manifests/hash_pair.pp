# Over a hash, one parameter is a [key, value] pair.
class each::hash_pair {
  { 'b' => 'one', 'a' => 'two' }.each |$p| {
    file { "/srv/conn3x-fixture/${p[0]}": content => $p[1] }
  }
}

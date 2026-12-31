# Over a hash, two parameters are its key and value, in the order written.
class each::hash {
  { 'b' => 'one', 'a' => 'two' }.each |$k, $v| {
    file { "/srv/conn3x-fixture/${k}": content => $v }
  }
}

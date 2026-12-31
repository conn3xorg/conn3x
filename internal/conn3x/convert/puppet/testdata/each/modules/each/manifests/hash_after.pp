# A hash that starts a statement after another is a syntax error.
class each::hash_after {
  file { '/srv/conn3x-fixture/first': content => 'first' }
  { 'b' => 'one' }.each |$k, $v| {
    file { "/srv/conn3x-fixture/${k}": content => $v }
  }
}

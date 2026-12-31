# Over an array of hashes, each item is one of them.
class each::hashes {
  [{ 'n' => 'b', 'c' => 'one' }, { 'n' => 'a', 'c' => 'two' }].each |$h| {
    file { "/srv/conn3x-fixture/${h['n']}": content => $h['c'] }
  }
}

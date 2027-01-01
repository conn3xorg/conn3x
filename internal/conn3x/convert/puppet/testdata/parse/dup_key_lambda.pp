class dup_key_lambda {
  [1].each |$i| {
    $h = {
      a => $i,
      a => 2,
    }
  }
}

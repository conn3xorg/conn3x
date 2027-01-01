class dup_key_selector {
  $x = "a"
  $s = $x ? {
    a => 1,
    a => 2,
  }
}

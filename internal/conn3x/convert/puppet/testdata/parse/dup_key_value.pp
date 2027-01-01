class dup_key_value {
  $x = "a"
  $h = {
    a => $x.upcase,
    a => 2,
  }
}

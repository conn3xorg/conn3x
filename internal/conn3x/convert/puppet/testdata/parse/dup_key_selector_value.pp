class dup_key_selector_value {
  $x = "a"
  $h = {
    b => 1,
    c => $x ? {
      a => $x.upcase,
      b => 2,
    },
  }
}

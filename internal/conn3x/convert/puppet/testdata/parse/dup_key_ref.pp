class dup_key_ref {
  $h = {
    File["/a"] => 1,
    File["/a"] => 2,
  }
}

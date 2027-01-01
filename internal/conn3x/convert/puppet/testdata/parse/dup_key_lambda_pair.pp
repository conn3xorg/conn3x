class dup_key_lambda_pair {
  $x = {}
  $h = {
    b => 0,
    a => $x.map |$k, $v| { 1 },
    b => 1,
  }
}

class dup_key_lambda_pair_distinct {
  $x = {}
  $h = {
    b => 0,
    a => $x.map |$k, $v| { 1 },
    c => 1,
  }
}

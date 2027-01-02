class dup_key_lambda_nested_distinct {
  $x = {}
  $y = {}
  $h = {
    b => 0,
    a => $x.map |$k = $y.map |$q, $r| { 1 }, $v| { 1 },
    c => 1,
  }
}

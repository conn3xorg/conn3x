class dup_key_lambda_nested {
  $x = {}
  $y = {}
  $h = {
    b => 0,
    a => $x.map |$k = $y.map |$q, $r| { 1 }, $v| { 1 },
    b => 1,
  }
}

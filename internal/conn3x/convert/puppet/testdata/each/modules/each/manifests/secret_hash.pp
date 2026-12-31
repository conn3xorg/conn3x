# Keys and values of a hash held in a variable named like a secret.
class each::secret_hash {
  $db_secrets = { 'zz-each-key' => 'zz-each-value' }
  $db_secrets.each |$k, $v| {
    file { '/srv/conn3x-fixture/h': content => "${k}=${v}", mode => '0600' }
  }
  $db_secrets.each |$pair| {
    file { '/srv/conn3x-fixture/p': content => $pair[1], mode => '0600' }
  }
}

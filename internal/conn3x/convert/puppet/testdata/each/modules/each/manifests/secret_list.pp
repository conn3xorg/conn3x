# Items of a list held in a variable named like a secret.
class each::secret_list {
  $passwords = ['zz-each-list-1', 'zz-each-list-2']
  $passwords.each |$i, $p| {
    file { "/srv/conn3x-fixture/l${i}": content => $p, mode => '0600' }
  }
}

# An item read through a parameter named like a secret.
class each::secret {
  ['hunter2each'].each |$password| {
    file { '/srv/conn3x-fixture/s': content => $password, mode => '0600' }
  }
}

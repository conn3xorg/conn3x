# Items of a class parameter named like a secret, in a title, a label and
# an exec's command.
class each::secret_param (Array $api_keys = ['zz-each-param']) {
  $api_keys.each |$t| {
    file { "/srv/conn3x-fixture/${t}": content => $t, mode => '0600' }
    exec { "/bin/echo ${t}": unless => '/bin/false' }
  }
}

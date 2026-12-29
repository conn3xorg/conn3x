# A failed resource: what depends on it is skipped, the rest still runs.
class order::failure {
  notify { 'f1': }
  exec { 'fails': command => '/bin/false' }
  notify { 'f2': require => Exec['fails'] }
  notify { 'f3': require => Notify['f2'] }
  notify { 'f4': }
}

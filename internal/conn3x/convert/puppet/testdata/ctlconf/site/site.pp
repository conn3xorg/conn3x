include role::early

File { mode => '0600' }

$greeting = 'top'

file { '/srv/conn3x-fixture/top':
  ensure  => file,
  content => "${greeting}\n",
}

node 'web1.example.com' {
  include role::web
}

# Facts read as values: a selector, and text.
class branches::values {
  $server = $facts['os']['family'] ? {
    'RedHat' => 'httpd',
    default  => 'apache2',
  }
  file { '/srv/conn3x-fixture/selector': content => $server }
  file { '/srv/conn3x-fixture/name': content => "${facts['os']['name']} ${facts['os']['release']['major']}" }
}

define web::site (String $root = "/srv/${title}") {
  package { "site-${title}": }
  service { "site-${name}": ensure => stopped, enable => false }
}

# A defined type with defaults of its own.
define defaults::own_site {
  File { mode => '0640' }
  file { "/srv/conn3x-fixture/${title}": content => $title }
}

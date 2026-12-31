# A defined type with no defaults of its own.
define defaults::site {
  file { "/srv/conn3x-fixture/${title}": content => $title }
}

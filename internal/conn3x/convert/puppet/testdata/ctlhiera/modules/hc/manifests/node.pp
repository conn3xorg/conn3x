# Includes hc::inner after its own file.
class hc::node {
  file { "/srv/conn3x-fixture/node": content => "node" }
  include hc::inner
}

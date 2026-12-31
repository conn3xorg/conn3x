# Over a Hiera value that differs from node to node.
class each::per_node {
  lookup('each::per_node', undef, 'first', []).each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}

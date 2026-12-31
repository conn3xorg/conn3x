# Each node tests one way Hiera classifies nodes; puppet.gen.sh ctlhiera
# records what OpenVox gives each.
node 'u2' {
  lookup('classes', undef).include
}
node 'u3' {
  lookup('classes', undef, 'unique').include
}
node 'u3u' {
  lookup('classes', undef, undef).include
}
node 'u4' {
  lookup('classes', undef, 'unique', []).include
}
node 'u4u' {
  lookup('classes', undef, undef, []).include
}
node 't3u' {
  lookup('classes', Array[String], undef).include
}
node 't4u' {
  lookup('classes', Array[String], undef, []).include
}
node 'lon1' {
  lookup('optf').include
}
node 'lon2' {
  lookup('optu').include
}
node 'lon3' {
  lookup('classes').include
}
node 'd1' {
  lookup('s', Array[String], 'deep').include
}
node 'd2' {
  lookup('sdeep').include
}
node 'd3' {
  lookup('mixed', Array[String], 'deep', []).include
}
node 'd5' {
  lookup('mixed', Array[String], 'unique', []).include
}
node 'd7' {
  lookup('mixed', Array, 'first', []).include
}
node 'n1' {
  lookup('nested').include
}
node 'n2' {
  lookup('nested', Array[String], 'unique', []).include
}
node 'n3' {
  lookup('nested', Array, 'first', []).include
}
node 'c1' {
  lookup('caps').include
}
node 'e1' {
  lookup('empty').include
}
node 'e2' {
  lookup('nul').include
}
node 'e3' {
  lookup('ints').include
}
node 'e4' {
  lookup('elist').include
}
node 'e5' {
  include lookup('elist'), m::a
}
node 'k1' {
  lookup('cfg.classes').include
}
node 'k2' {
  lookup('"cfg.classes"').include
}
node 'g1' {
  lookup('missing', Array[String], 'first', 'm::a').include
}
node 'g2' {
  lookup('missing', Array[String], 'unique', 'm::a').include
}
node 'g3' {
  lookup('missing', Array, 'first', ['m::a', 'm::b']).include
}
node 'g4' {
  lookup('missing', Array[String], 'first', undef).include
}
node 'i1' {
  include m::b
  lookup('classes', Array[String], 'unique', []).include
  include m::a, m::e
}
node 'p1' {
  lookup('classes').include('m::e')
}
node 'p2' {
  lookup('classes').include()
}
node 's1' {
  lookup('s').each |$c| { include $c }
}
node 's3' {
  each(lookup('classes')) |$c| { include $c }
}
node 'h1' {
  hiera_include('s')
}
node 'h2' {
  hiera_include('nested')
}
node 'h3' {
  hiera_include('missing')
}
node 'h4' {
  hiera_include('opth')
}
node 'o1' {
  lookup('opth').include
}
node 'o2' {
  lookup('optd').include
}
node 'o3' {
  lookup('optko').include
}
node 'o4' {
  lookup('optko', Array[String], 'unique', []).include
}
node 'r1' {
  require lookup('classes')
}
node 'r2' {
  contain lookup('classes')
}
node 'w1.example.com' {
  lookup('classes', Array[String], 'unique', []).include
}
node 'f1' {
  lookup('classes', Array[String], 'unique', []).include
}
node 'x1' {
  lookup('classes', Array[String[1]], 'unique', []).include
}
node 'y1' {
  include m::a
  hiera_include('classes')
  lookup('classes').include
  include m::c
}
node default {
  lookup('classes', Array[String], 'unique', ['m::h']).include
}
node 'n4' {
  lookup('nested', Array[String], 'first', []).include
}

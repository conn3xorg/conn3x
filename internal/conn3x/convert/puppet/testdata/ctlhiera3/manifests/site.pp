# Each node tests one way Hiera classifies nodes; puppet.gen.sh ctlhiera
# records what OpenVox gives each.
node 'eh1' {
  lookup('oh', Array[String], 'hash', []).include
}
node 'eh2' {
  lookup('oh2', Array[String], 'hash', []).include
}
node 'oh1' {
  lookup('oh').include
}
node 'oh2' {
  lookup('oh2').include
}
node 'sd1' {
  lookup('sd1').include
}
node 'ld1' {
  lookup('ld').include
}
node 'mx2' {
  lookup('mixed2').include
}
node 'hs1' {
  lookup('hs').include
}
node 'hs2' {
  lookup('hs', Array[String], 'unique', []).include
}
node 'ty1' {
  lookup('classes', Array, 'unique').include
}
node 'ty2' {
  lookup('classes', Array[String], 'first', 'x', 'y').include
}
node 'ty3' {
  lookup('classes', String, 'first', 'x').include
}
node 'hi1' {
  hiera_include('classes', undef)
}
node 'hi2' {
  hiera_include('missing', [])
}
node 'hi3' {
  hiera_include('missing', ['m::d'])
}
node 'in1' {
  if true { lookup('classes').include }
}
node 'in2' {
  $c = lookup('classes')
  include $c
}
node 'in3' {
  lookup('classes').each |$c| { include $c
 include m::e }
}
node 'in4' {
  include lookup('classes', Array[String], 'unique', []) , 'm::e'
}
node 'in5' {
  lookup('classes').include
  class { 'm::e': }
}
node 'in6' {
  class { 'm::a': }
  lookup('classes').include
}
node 'in7' {
  lookup('classes', Array[String], 'unique', []).include ; include m::e
}
node 'in8' {
  lookup('classes') .include
}
node 'in9' {
  lookup ('classes').include
}
node 'in10' {
  lookup('classes').include
  .each |$x| { }
}
node 'in11' {
  hiera_include ('classes')
}
node 'in12' {
  Lookup('classes').include
}
node 'in13' {
  lookup('classes', Array[String], 'unique', []).include |$x| { }
}
# A deep merge with a non-list between two lists: Puppet folds from the
# highest level down, so the node's list and common's both stay.
node 'dm1' {
  lookup('dm1').include
}
node 'dm2' {
  lookup('dm2').include
}
# each over a text default walks its characters.
node 'gd1' {
  lookup('missing', undef, 'first', 'm::a').each |$c| { include $c }
}

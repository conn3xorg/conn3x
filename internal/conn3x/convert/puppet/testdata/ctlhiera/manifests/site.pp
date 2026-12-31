include hc::top

node /^first/ {
  include hc::before
  lookup('classes', Array[String], 'first', []).include
  include hc::after
}

node /^uniq/ {
  include hc::before
  lookup('classes', Array[String], 'unique', []).include
  include hc::after
}

node /^deep/ {
  lookup('classes', Array[String], 'deep', []).include
}

node /^hash/ {
  lookup('classes', Array[String], 'hash', []).include
}

node /^opts/ {
  lookup('uclasses').include
}

node /^optfirst/ {
  lookup('fclasses').include
}

node /^hinc/ {
  hiera_include('classes')
}

node /^hopts/ {
  hiera_include('fclasses')
}

node /^each/ {
  lookup('classes', Array[String], 'unique', []).each |$c| { include $c }
}

node /^incl/ {
  include lookup('classes', Array[String], 'unique', [])
}

node /^dflt/ {
  lookup('missing', Array[String], 'unique', ['hc::common']).include
}

node /^nodef/ {
  lookup('missing').include
}

node /^str/ {
  lookup('sclasses').include
}

node /^notype/ {
  lookup('classes', undef, 'unique').include
}

node /^typed/ {
  lookup('sclasses', Array[String]).include
}

node /^single/ {
  lookup('oclasses', Array[String], 'unique').include
}

node default {
  lookup('classes', Array[String], 'unique', []).include
}

# A default path reaches the exec that way, so Puppet runs it.
class inh::reach_exec {
  include inh::reach_e
  include inh::xkid
}

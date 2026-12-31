# Defaults after an include reach a defined type's instance the included
# class declares, as Puppet evaluates it once the classes are done, but
# not the class's own resources.
class defaults::late_reach {
  include defaults::late_b
  File { mode => '0600' }
}

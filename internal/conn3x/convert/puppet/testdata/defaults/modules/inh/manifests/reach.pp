# The class that inherits takes the defaults of the scope that declared
# its params class first, by dynamic scope.
class inh::reach {
  include inh::reach_a
  include inh::kid
}

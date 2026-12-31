# A class the lambda includes reads, qualified, a variable the class
# inherits: it finds the lambda's parameter.
class each::q_inh2 inherits each::q_base {
  ['item'].each |$b| { include each::q_inh2_class }
}

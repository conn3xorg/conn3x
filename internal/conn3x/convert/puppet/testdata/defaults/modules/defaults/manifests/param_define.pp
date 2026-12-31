# The same through a defined type's parameter, with the later include in
# another defined type's instance.
class defaults::param_define {
  defaults::param_d { 'p': }
  defaults::deep_e { 'q': }
}

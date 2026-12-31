# A defined type's instance declared in a class another class includes
# after its defaults.
class defaults::define_class {
  File { owner => 'nobody' }
  include defaults::define_late
}

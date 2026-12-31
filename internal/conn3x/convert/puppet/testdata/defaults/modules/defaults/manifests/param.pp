# defaults::inner declared first by a template in a class parameter's
# default, under the defaults of the class it includes.
class defaults::param {
  include defaults::param_a
  include defaults::inner
}

# A template that declares defaults::inner with scope.call_function in a
# tag that prints nothing, under tmpl_cl's defaults.
class defaults::tmpl_call {
  include defaults::tmpl_cl
  include defaults::inner
}

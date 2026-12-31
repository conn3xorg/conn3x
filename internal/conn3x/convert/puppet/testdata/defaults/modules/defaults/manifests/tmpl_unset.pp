# The same with a template that reads a variable that isn't set.
class defaults::tmpl_unset {
  include defaults::tmpl_un
  include defaults::inner
}

# A template that declares defaults::inner by calling a loop's item's
# name, eval, which Ruby reads as Kernel's eval.
class defaults::tmpl_evalloop {
  include defaults::tmpl_ev
  include defaults::inner
}

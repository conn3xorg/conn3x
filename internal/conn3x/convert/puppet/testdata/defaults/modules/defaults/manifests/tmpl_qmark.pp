# A template that declares defaults::inner where a reader that took ?'
# for the start of a string would see only literals.
class defaults::tmpl_qmark {
  include defaults::tmpl_qm
  include defaults::inner
}

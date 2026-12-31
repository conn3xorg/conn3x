# defaults::inner declared first by an inline_template.
class defaults::tmpl {
  include defaults::tmpl_a
  include defaults::inner
}

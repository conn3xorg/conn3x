# A template the converter can't read, which can't declare a class: a
# Ruby method call. defaults::inner doesn't take tmpl_jn's defaults.
class defaults::tmpl_join {
  include defaults::tmpl_jn
  include defaults::inner
}

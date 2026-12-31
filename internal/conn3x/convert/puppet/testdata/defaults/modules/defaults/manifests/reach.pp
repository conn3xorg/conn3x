# Defaults in the class that includes defaults::inner.
class defaults::reach {
  File { mode => '0600' }
  include defaults::inner
}

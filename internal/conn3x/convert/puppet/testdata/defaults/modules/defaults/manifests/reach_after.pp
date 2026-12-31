# The same, with the defaults after the include.
class defaults::reach_after {
  include defaults::inner
  File { mode => '0600' }
}

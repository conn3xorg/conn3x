# Resources with no relationship go in the order they're declared; ones
# that wait for another go as soon as it's done.
class order::basic {
  notify { 'a': }
  notify { 'b': }
  notify { 'c': require => Notify['d'] }
  notify { 'd': }
  notify { 'e': before => Notify['b'] }
  notify { 'f': }
}

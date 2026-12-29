# A cycle: Puppet refuses the catalog.
class order::cycle {
  notify { 'x1': require => Notify['x2'] }
  notify { 'x2': require => Notify['x1'] }
  notify { 'x3': }
}

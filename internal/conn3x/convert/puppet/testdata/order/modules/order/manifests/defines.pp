# Where a defined type's resources land, and a relationship with one.
class order::defines {
  notify { 'd1': }
  order::thing { 'x': }
  notify { 'd2': }
  order::thing { 'y': suffix => 'other' }
  notify { 'd3': }
  notify { 'd0': require => Order::Thing['y'] }
}

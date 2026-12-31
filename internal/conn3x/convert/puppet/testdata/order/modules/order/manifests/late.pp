# A resource that requires a class or a defined type's instance declared
# after it waits for what's declared between them, as the class's or the
# instance's end takes the place it's declared at.
class order::late {
  notify { 'w0': require => Class['order::late_empty'] }
  notify { 'x1': }
  include order::late_empty
  notify { 'w1': require => Class['order::late_full'] }
  notify { 'x2': }
  include order::late_full
  notify { 'w2': require => Order::Thing['late'] }
  notify { 'x3': }
  order::thing { 'late': }
}

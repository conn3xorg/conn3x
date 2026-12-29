# A defined type declared in an included class: whether its resources
# wait for the end of that class or of everything.
class order::defines_late {
  notify { 'l1': }
  include order::defines_inner
  notify { 'l2': }
}

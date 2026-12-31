# if, elsif, else and unless in Ruby, on Puppet's values: an empty
# string and 0 are true, undef and false aren't, and == compares text by
# case, and a number with text never the same.
class templates::erb_conds {
  $empty = ''
  $zero = 0
  $text_zero = '0'
  $off = false
  $nothing = undef
  $mode = 'b'
  file { '/srv/conn3x-fixture/erb_conds': content => template('templates/erb_conds.erb') }
}

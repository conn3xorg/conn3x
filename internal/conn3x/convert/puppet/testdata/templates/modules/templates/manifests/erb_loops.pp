# each do |item| over a list, nested, and over one scope[] reads.
class templates::erb_loops {
  $servers = ['a.example', 'b.example']
  $ports = [80, 443]
  file { '/srv/conn3x-fixture/erb_loops': content => template('templates/erb_loops.erb') }
}

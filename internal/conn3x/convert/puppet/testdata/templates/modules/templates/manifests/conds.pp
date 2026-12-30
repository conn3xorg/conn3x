# if, elsif, else and unless, on what Puppet takes as true: an empty
# string and 0 are, undef and false aren't.
class templates::conds {
  file { '/srv/conn3x-fixture/conds':
    content => epp('templates/conds.epp', { 'empty' => '', 'zero' => 0, 'off' => false, 'mode' => 'b', 'list' => ['x'] }),
  }
}

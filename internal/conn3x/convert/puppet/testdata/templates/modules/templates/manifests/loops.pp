# each over a list of text, an empty list, numbers, and one loop in
# another.
class templates::loops {
  file { '/srv/conn3x-fixture/loops':
    content => epp('templates/loops.epp', { 'servers' => ['a.example', 'b.example'], 'none' => [], 'ports' => [80, 443] }),
  }
}

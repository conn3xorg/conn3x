# Parameters of each data type the converter checks, given values of it,
# or undef, which takes the default where there is one.
class templates::types {
  file { '/srv/conn3x-fixture/types':
    content => epp('templates/types.epp', { 's' => undef, 'o' => undef, 'i' => 0x10, 'u' => undef, 'n' => 1, 'h' => {}, 'a' => [1], 'oi' => undef, 'l' => ['p', 'q'] }),
  }
}

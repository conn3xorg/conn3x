# What <%= %> prints for numbers, booleans and undef, and text holding
# what templatefile reads as its own syntax.
class templates::prints {
  file { '/srv/conn3x-fixture/prints':
    content => epp('templates/prints.epp', { 'n' => 0x10, 'yes' => true, 'nothing' => undef, 'dollar' => '${x} %{y}' }),
  }
}

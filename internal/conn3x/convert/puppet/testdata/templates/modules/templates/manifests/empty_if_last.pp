# The template ends in an if with nothing in it, and only a comment after
# it: Puppet takes it.
class templates::empty_if_last {
  file { '/srv/conn3x-fixture/empty_if_last': content => epp('templates/empty_if_last.epp') }
}

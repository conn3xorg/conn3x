# Whether a reference by the vcsrepo's namevar, not its title, finds it.
class alias::vcsrepo {
  vcsrepo { 'v': path => '/srv/conn3x-fixture/v', provider => git, source => 'file:///srv/conn3x-fixture/none.git' }
  notify { 'probe':
    require => Vcsrepo['/srv/conn3x-fixture/v'],
  }
}

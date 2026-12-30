class dupes::vcsrepo_cross {
  vcsrepo { '/srv/c3xa': ensure => absent, provider => git, path => '/srv/c3xb' }
  vcsrepo { 'c3xc': ensure => absent, provider => git, path => '/srv/c3xa' }
}

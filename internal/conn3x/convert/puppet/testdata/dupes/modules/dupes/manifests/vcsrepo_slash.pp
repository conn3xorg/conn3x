class dupes::vcsrepo_slash {
  vcsrepo { '/srv/c3xdupe': ensure => absent, provider => git }
  vcsrepo { '/srv/c3xdupe/': ensure => absent, provider => git }
}

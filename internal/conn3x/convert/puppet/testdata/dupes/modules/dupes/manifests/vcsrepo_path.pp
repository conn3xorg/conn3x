# Forge types, recorded by dupes_forge on Debian, with puppetlabs-vcsrepo.
class dupes::vcsrepo_path {
  vcsrepo { '/srv/c3xdupe': ensure => absent, provider => git }
  vcsrepo { 'c3xdupe2': ensure => absent, provider => git, path => '/srv/c3xdupe' }
}

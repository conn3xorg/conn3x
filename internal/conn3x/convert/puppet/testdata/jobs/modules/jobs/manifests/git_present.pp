# A checkout with ensure => present and no revision, which puppet.gen.sh
# applies, moves main on, and applies again.
class jobs::git_present {
  vcsrepo { '/srv/c3x/present':
    ensure   => present,
    provider => git,
    source   => 'file:///srv/conn3x-git/src.git',
  }
}

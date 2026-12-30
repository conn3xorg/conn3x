# Checkouts of the repository puppet.gen.sh makes at
# /srv/conn3x-git/src.git, whose main, feature and v1 are each a
# different commit.
class jobs::git {
  vcsrepo { '/srv/c3x/latest':
    ensure   => latest,
    provider => git,
    source   => 'file:///srv/conn3x-git/src.git',
  }
  vcsrepo { '/srv/c3x/branch':
    ensure   => latest,
    provider => git,
    source   => 'file:///srv/conn3x-git/src.git',
    revision => 'feature',
  }
  vcsrepo { '/srv/c3x/tag':
    ensure   => present,
    provider => git,
    source   => 'file:///srv/conn3x-git/src.git',
    revision => 'v1',
  }
  vcsrepo { '/srv/c3x/shallow':
    ensure   => latest,
    provider => git,
    source   => 'file:///srv/conn3x-git/src.git',
    revision => 'main',
    depth    => 1,
  }
}

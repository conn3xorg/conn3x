# An apt repository with its key from the module's files/. The host
# doesn't resolve, and apt-get update only warns about that.
class jobs::apt {
  apt::source { 'c3xrepo':
    location => 'https://c3x.invalid/debian',
    release  => 'trixie',
    repos    => 'main contrib',
    key      => {
      name   => 'c3xrepo.asc',
      source => 'puppet:///modules/jobs/c3x.asc',
    },
  }
}

# c3xmove is already there, with its home /srv/c3xold holding a file.
class users::move {
  user { 'c3xmove': ensure => present, home => '/srv/c3xnew', managehome => true }
}

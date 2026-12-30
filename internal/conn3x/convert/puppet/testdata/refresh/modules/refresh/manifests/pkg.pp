class refresh::pkg {
  package { 'coreutils':
    ensure => installed,
  }
}

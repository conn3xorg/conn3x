# A class that refreshes: any of its resources changing restarts a.
class refresh::from {
  contain refresh::conf
  service { 'a':
    ensure    => running,
    subscribe => Class['refresh::conf'],
  }
}

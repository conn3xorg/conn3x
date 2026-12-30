# A class parameter Hiera sets on web1 alone, printed whole by the
# template.
class templates::host (
  String $motd = 'the default motd',
) {
  file { '/srv/conn3x-fixture/host':
    content => epp('templates/host.epp', { 'motd' => $motd }),
  }
}

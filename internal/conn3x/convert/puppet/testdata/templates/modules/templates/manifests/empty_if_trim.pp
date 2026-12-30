# The template's empty if is followed by a line break its -%> trims:
# Puppet still refuses it as having no effect, and the catalog.
class templates::empty_if_trim {
  file { '/srv/conn3x-fixture/empty_if_trim': content => epp('templates/empty_if_trim.epp') }
}

# Each way a tag trims the text around it, or doesn't.
class templates::trim {
  file { '/srv/conn3x-fixture/trim': content => epp('templates/trim.epp') }
}

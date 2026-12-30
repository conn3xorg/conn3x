# The template's empty if has spaces and then a comment after it, which
# OpenVox takes; the converter leaves it for review.
class templates::empty_if_ws {
  file { '/srv/conn3x-fixture/empty_if_ws': content => epp('templates/empty_if_ws.epp') }
}

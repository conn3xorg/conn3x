# The template ends in text and then a comment, and OpenVox writes none
# of the text; the converter leaves it for review.
class templates::tail_comment {
  file { '/srv/conn3x-fixture/tail_comment': content => epp('templates/tail_comment.epp') }
}

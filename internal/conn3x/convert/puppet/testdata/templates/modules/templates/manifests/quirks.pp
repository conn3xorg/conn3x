# Where a tag ends and what text writes: a comment passes over %%>, each
# run of text has its own %%> written as %>, a # comment in a tag hides
# a %>, and quotes in an interpolation do too; and an if with only a
# space, an empty else or an empty first branch, and an empty each.
class templates::quirks {
  file { '/srv/conn3x-fixture/quirks':
    content => epp('templates/quirks.epp', { 'h' => { '%>' => 'p', '}' => 'q' } }),
  }
}

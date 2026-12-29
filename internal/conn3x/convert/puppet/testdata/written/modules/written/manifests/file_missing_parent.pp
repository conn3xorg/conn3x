# A file whose parent is missing.
class written::file_missing_parent {
  file { '/srv/conn3x-fixture/f':
    content => "x\n",
  }
}

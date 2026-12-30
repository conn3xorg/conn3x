# No ensure, on a host without either.
class users::noensure {
  user { 'c3xnoensure': uid => 4300 }
  group { 'c3xnoensuregrp': gid => 4301 }
}

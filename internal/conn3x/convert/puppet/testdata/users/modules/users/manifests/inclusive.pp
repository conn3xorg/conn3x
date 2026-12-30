# c3xmember is already in c3xpre.
class users::inclusive {
  user { 'c3xmember': ensure => present, groups => ['c3xteam'], membership => inclusive }
}

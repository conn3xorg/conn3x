# c3xmember is already in c3xpre; membership is left to its default,
# minimum.
class users::minimum {
  user { 'c3xmember': ensure => present, groups => ['c3xteam'] }
}

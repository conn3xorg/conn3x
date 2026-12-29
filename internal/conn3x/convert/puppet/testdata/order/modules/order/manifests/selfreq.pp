# A class that requires itself: how Puppet names the cycle through it.
class order::selfreq {
  notify { 'p': }
  require order::selfreq
  notify { 'q': }
}

# A SHA-512 crypt hash of a throwaway fixture password, the one the chef
# fixtures use.
class users::password {
  user { 'c3xpw': ensure => present, password => '$6$c3xfixture$YRXfafhgm1sswDwxvNzRQt/SCyvcRQPxMVuOCV/hgH0cljEyY5.cb9uOi/4fFK40eZDkuZc/RBWrMo4XoAJFs0' }
}

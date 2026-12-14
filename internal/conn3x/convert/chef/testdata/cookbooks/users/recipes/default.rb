# Users and groups as Chef makes them on a host that has none of them.
# The password is a SHA-512 crypt hash of a throwaway fixture password.

group 'c3xgrp' do
  gid 4100
end

group 'c3xsysgrp' do
  system true
end

# No properties, so manage_home is Chef's default.
user 'c3xplain'

user 'c3xhome' do
  manage_home true
end

user 'c3xfull' do
  uid 4101
  gid 'c3xgrp'
  home '/srv/c3xfull'
  shell '/bin/false'
  comment 'Fixture user'
  manage_home true
  password '$6$c3xfixture$YRXfafhgm1sswDwxvNzRQt/SCyvcRQPxMVuOCV/hgH0cljEyY5.cb9uOi/4fFK40eZDkuZc/RBWrMo4XoAJFs0'
end

user 'c3xsys' do
  system true
  shell '/usr/sbin/nologin'
end

user 'c3xlocked' do
  password '$6$c3xfixture$YRXfafhgm1sswDwxvNzRQt/SCyvcRQPxMVuOCV/hgH0cljEyY5.cb9uOi/4fFK40eZDkuZc/RBWrMo4XoAJFs0'
  action [:create, :lock]
end

user 'c3xunlocked' do
  password '$6$c3xfixture$YRXfafhgm1sswDwxvNzRQt/SCyvcRQPxMVuOCV/hgH0cljEyY5.cb9uOi/4fFK40eZDkuZc/RBWrMo4XoAJFs0'
  action [:create, :unlock]
end

# A dnf repository whose key is the cookbook's files/default/c3x.asc,
# put in place by the cookbook_file before it. make_cache false, as the
# host doesn't resolve, and building the cache would fail the run.
cookbook_file '/etc/pki/rpm-gpg/c3x.asc' do
  source 'c3x.asc'
  mode '0644'
end

yum_repository 'c3xrepo' do
  baseurl 'https://c3x.invalid/el/$releasever/$basearch'
  gpgkey 'file:///etc/pki/rpm-gpg/c3x.asc'
  description 'Conn3x fixture'
  priority '10'
  make_cache false
end

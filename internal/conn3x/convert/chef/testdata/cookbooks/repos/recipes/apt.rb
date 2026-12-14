# An apt repository with its key from the cookbook's files/. The host
# doesn't resolve, and apt-get update only warns about that.
apt_repository 'c3xrepo' do
  uri 'https://c3x.invalid/debian'
  distribution 'trixie'
  components ['main', 'contrib']
  key 'c3x.asc'
end

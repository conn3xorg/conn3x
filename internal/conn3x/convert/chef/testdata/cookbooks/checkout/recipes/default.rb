# Checkouts of the repository chef.gen.sh makes at
# /srv/conn3x-git/src.git, whose main, feature and v1 are each a
# different commit.

directory '/srv/c3x' do
  mode '0755'
end

git '/srv/c3x/head' do
  repository 'file:///srv/conn3x-git/src.git'
end

git '/srv/c3x/branch' do
  repository 'file:///srv/conn3x-git/src.git'
  revision 'feature'
end

git '/srv/c3x/tag' do
  repository 'file:///srv/conn3x-git/src.git'
  revision 'v1'
end

git '/srv/c3x/deploy' do
  repository 'file:///srv/conn3x-git/src.git'
  revision 'feature'
  checkout_branch 'deploy'
end

git '/srv/c3x/shallow' do
  repository 'file:///srv/conn3x-git/src.git'
  depth 1
end

# A checkout whose parent directory isn't there.
git '/srv/c3x/missing/app' do
  repository 'file:///srv/conn3x-git/src.git'
end

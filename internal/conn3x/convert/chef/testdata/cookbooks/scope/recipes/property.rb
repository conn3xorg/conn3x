# A property the file resource doesn't have.
file '/srv/c3x-scope/a' do
  content "a\n"
end

file '/srv/c3x-scope/b' do
  content "b\n"
  c3x_nothing true
end

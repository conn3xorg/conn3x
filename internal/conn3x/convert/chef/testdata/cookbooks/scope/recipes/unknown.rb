# A resource Chef doesn't ship, and no cookbook of the run defines.
file '/srv/c3x-scope/a' do
  content "a\n"
end

c3x_nothing 'x'

file '/srv/c3x-scope/b' do
  content "b\n"
end

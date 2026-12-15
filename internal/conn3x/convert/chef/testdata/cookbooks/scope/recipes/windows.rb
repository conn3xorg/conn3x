# A resource Chef ships for another platform only.
file '/srv/c3x-scope/a' do
  content "a\n"
end

windows_feature 'x'

file '/srv/c3x-scope/b' do
  content "b\n"
end

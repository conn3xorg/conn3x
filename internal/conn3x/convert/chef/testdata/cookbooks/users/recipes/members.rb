# chef.gen.sh makes the group c3xpre first, with the user c3xmember in
# it, for the record to show what a group resource that lists no members
# does to the members a group already has, and what one that lists them
# puts in.

group 'c3xpre'

group 'c3xteam' do
  members ['c3xmember']
end

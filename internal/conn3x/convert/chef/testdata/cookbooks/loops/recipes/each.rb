# Loops over literal lists. The loop variable is read as a whole value
# and in strings; two resources in a body; one name made twice; numbers.
%w(c3x-a c3x-b).each do |n|
  file "/srv/c3x-loops/#{n}" do
    content n
  end
end

['x', 'y'].each do |n|
  execute "log #{n}" do
    command "echo exec #{n} >> /srv/c3x-loops/log"
    creates "/srv/c3x-loops/#{n}"
  end
  file "/srv/c3x-loops/#{n}" do
    content "#{n}\n"
  end
end

[1, 2].each do |i|
  execute 'same' do
    command "echo same #{i} >> /srv/c3x-loops/log"
    not_if "grep -qx 'same #{i}' /srv/c3x-loops/log"
  end
  file '/srv/c3x-loops/same' do
    content "#{i}\n"
  end
end

%w(/srv/c3x-loops/f1 /srv/c3x-loops/f2).each do |f|
  file f do
    content "f\n"
  end
end

[80, 443].each do |port|
  file "/srv/c3x-loops/port-#{port}" do
    content "#{port}\n"
  end
end

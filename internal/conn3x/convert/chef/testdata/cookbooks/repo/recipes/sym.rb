case node['c3x']['sym']
when 'on'
  file '/srv/c3x-repo/sym' do
    content 'text'
  end
when :on
  file '/srv/c3x-repo/sym' do
    content 'symbol'
  end
end

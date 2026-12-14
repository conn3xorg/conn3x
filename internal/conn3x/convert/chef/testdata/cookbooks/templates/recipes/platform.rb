# Chef fails this: a template has no platform_family?.
template '/srv/c3x-tmpl/platform' do
  source 'platform.erb'
end

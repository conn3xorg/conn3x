directory '/srv/c3x-tmpl'

template '/srv/c3x-tmpl/text' do
  source 'text.erb'
  variables(name: 'web')
end

template '/srv/c3x-tmpl/trim' do
  source 'trim.erb'
  variables(name: 'web', yes: true)
end

# The same source with other variables: other branches are taken.
template '/srv/c3x-tmpl/trim2' do
  source 'trim.erb'
  variables(name: 'other', yes: false)
end

template '/srv/c3x-tmpl/if' do
  source 'if.erb'
  mode '0640'
  variables(empty: '', zero: 0, f: false, n: nil, name: 'web', num: 4, sym: :a, h: { k: 1 })
end

template '/srv/c3x-tmpl/each' do
  source 'each.erb'
  variables(list: ['a', 'b', 3])
end

template '/srv/c3x-tmpl/print' do
  source 'print.erb'
  variables(num: 4, t: true, f: false, n: nil, sym: :a, h: { k: 1 }, inj: '${x} %{y}')
end

# No source: which name Chef looks for, the title's or the path's, and
# the title's base name or all of it.
template 'title' do
  path '/srv/c3x-tmpl/bypath'
end

template '/srv/c3x-tmpl/named'

# Set as Chef compiles the recipe, so before any template renders.
node.default['c3xt']['late'] = 'set in the recipe, below every template'

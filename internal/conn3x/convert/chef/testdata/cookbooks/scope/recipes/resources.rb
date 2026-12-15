# Not a recipe to convert: writes each name in Chef's recipe DSL that Chef
# finds a resource for on this host, one a line, with the properties of
# the resource it finds, sorted.
names = Chef::DSL::Resources.instance_methods.map(&:to_s).sort
lines = names.filter_map do |n|
  klass = Chef::ResourceResolver.resolve(n.to_sym, node: node)
  ([n] + klass.properties.keys.map(&:to_s).sort).join(' ') if klass
rescue StandardError
  nil
end
file '/srv/c3x-scope/resources' do
  content lines.join("\n") + "\n"
end

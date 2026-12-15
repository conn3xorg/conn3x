# Not a recipe to convert: writes each name in Chef's recipe DSL that Chef
# finds a resource for on this host, one a line, with the properties of
# the resource it finds, sorted; and, to compile_time, those whose
# compile_time defaults to true, which converge as Chef compiles the run.
names = Chef::DSL::Resources.instance_methods.map(&:to_s).sort
found = names.filter_map do |n|
  klass = Chef::ResourceResolver.resolve(n.to_sym, node: node)
  [n, klass] if klass
rescue StandardError
  nil
end
file '/srv/c3x-scope/resources' do
  content found.map { |n, k| ([n] + k.properties.keys.map(&:to_s).sort).join(' ') }.join("\n") + "\n"
end
file '/srv/c3x-scope/compile_time' do
  content found.select { |_, k| k.properties[:compile_time].default == true }.map { |n, _| n + "\n" }.join
end

# What data_bag_item and data_bag give, each in a file of its own, or
# the exception they raise. The converter leaves this recipe for review.
require 'json'

{
  'class' => -> { data_bag_item('users', 'deploy').class.to_s },
  'raw_data' => -> { JSON.generate(data_bag_item('users', 'deploy').raw_data) },
  'raw_data_class' => -> { data_bag_item('users', 'deploy').raw_data.class.to_s },
  'to_hash' => -> { JSON.generate(data_bag_item('users', 'deploy').to_hash) },
  'id' => -> { data_bag_item('users', 'deploy')['id'].inspect },
  'symbol_key' => -> { data_bag_item('users', 'deploy')[:shell].inspect },
  'nested_symbol_key' => -> { data_bag_item('users', 'deploy')['nested'][:k].inspect },
  'missing_key' => -> { data_bag_item('users', 'deploy')['nope'].inspect },
  'list' => -> { JSON.generate(data_bag('users')) },
  'renamed' => -> { JSON.generate(data_bag_item('users', 'renamed').raw_data) },
  'by_id' => -> { JSON.generate(data_bag_item('users', 'other').raw_data) },
  'noid' => -> { JSON.generate(data_bag_item('users', 'noid').raw_data) },
  'dotted' => -> { JSON.generate(data_bag_item('users', 'dot.ted').raw_data) },
  'encrypted' => -> { JSON.generate(data_bag_item('secrets', 'db').raw_data) },
  'mixed' => -> { JSON.generate(data_bag_item('secrets', 'mixed')['password']) },
  'up_bag' => -> { JSON.generate(data_bag_item('../users', 'deploy').raw_data) },
  'up_item' => -> { JSON.generate(data_bag_item('users', '../users/deploy').raw_data) },
  'no_bag' => -> { JSON.generate(data_bag_item('nosuch', 'deploy').raw_data) },
  'no_item' => -> { JSON.generate(data_bag_item('users', 'nosuch').raw_data) },
}.each do |name, read|
  value = begin
    read.call
  rescue StandardError => e
    "raised #{e.class}"
  end
  file "/srv/c3x-bags/#{name}" do
    content value
  end
end

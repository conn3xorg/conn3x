# Each resource is converged where it's listed, an include_recipe's at the
# include, and a recipe included a second time adds nothing.
package 'tree'
include_recipe 'order::tools'
include_recipe 'helper'

service 'conn3x-fixture' do
  action :nothing
end

include_recipe 'order::tools'
package 'bc' do
  action :install
end

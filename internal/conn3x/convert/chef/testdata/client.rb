# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# chef.gen.sh runs cinc-client with this, in local mode, on the fixture
# cookbooks, with what it writes kept under CONN3X_CINC_DIR.
cookbook_path File.join(File.dirname(__FILE__), 'cookbooks')
chef_repo_path ENV.fetch('CONN3X_CINC_DIR')
file_cache_path File.join(ENV.fetch('CONN3X_CINC_DIR'), 'cache')
chef_guid_path File.join(ENV.fetch('CONN3X_CINC_DIR'), 'chef_guid')
file_backup_path File.join(ENV.fetch('CONN3X_CINC_DIR'), 'backup')
node_name 'fixture'
require File.join(File.dirname(__FILE__), 'handler.rb')
report_handlers << Conn3xOrder.new
if ENV['CONN3X_CINC_UPDATED']
  report_handlers << Conn3xUpdated.new
  exception_handlers << Conn3xUpdated.new
end
report_handlers << Conn3xAttrs.new if ENV['CONN3X_CINC_ATTRS']
report_handlers << Conn3xRun.new if ENV['CONN3X_CINC_RUN']
role_path File.join(File.dirname(__FILE__), 'roles')
environment_path File.join(File.dirname(__FILE__), 'environments')
data_bag_path File.join(File.dirname(__FILE__), 'data_bags')

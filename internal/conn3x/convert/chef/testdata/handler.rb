# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# A report handler, loaded by client.rb, that writes each resource of the
# run, in the order it converged, as the recipe named it (package, not
# the apt_package or dnf_package it became), with its actions, as JSON to the file
# CONN3X_CINC_OUT names.
require 'chef/handler'
require 'json'

class Conn3xOrder < Chef::Handler
  def report
    order = run_status.all_resources.map { |r| ["#{r.declared_type}[#{r.name}]", Array(r.action).map(&:to_s)] }
    File.write(ENV.fetch('CONN3X_CINC_OUT'), JSON.generate(order))
  end
end

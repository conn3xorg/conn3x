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

# Conn3xUpdated writes the line of each resource that changed in the run,
# in the order they converged, as JSON to the file CONN3X_CINC_UPDATED
# names, whether the run failed or not.
class Conn3xUpdated < Chef::Handler
  def report
    lines = run_status.updated_resources.map { |r| r.source_line.to_s[/:(\d+)/, 1].to_i }
    File.write(ENV.fetch('CONN3X_CINC_UPDATED'), JSON.generate(lines))
  end
end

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

# Conn3xAttrs writes, as JSON to the file CONN3X_CINC_ATTRS names, Ohai's
# platform and platform_family, the node's merged c3x attributes, and the
# path, content and mode of each file resource of the run, in the order
# they converged, as the recipe set them.
class Conn3xAttrs < Chef::Handler
  def report
    files = run_status.all_resources.select { |r| r.declared_type == :file }.map { |r| [r.path, r.content, r.mode] }
    File.write(ENV.fetch('CONN3X_CINC_ATTRS'), JSON.pretty_generate({
      'platform' => node['platform'], 'platform_family' => node['platform_family'],
      'c3x' => node['c3x'].to_hash, 'files' => files
    }))
  end
end

# Conn3xRun writes, as JSON to the file CONN3X_CINC_RUN names, the run's
# environment, its expanded roles and recipes, the node's merged c3x
# attributes, and the path and content of each file resource, in the
# order they converged.
class Conn3xRun < Chef::Handler
  def report
    files = run_status.all_resources.select { |r| r.declared_type == :file }.map { |r| [r.path, r.content] }
    File.write(ENV.fetch('CONN3X_CINC_RUN'), JSON.generate({
      'environment' => node.chef_environment, 'roles' => node['roles'], 'recipes' => node['recipes'],
      'c3x' => node['c3x'].to_hash, 'files' => files
    }))
  end
end

name 'staging'
description 'An environment in Ruby.'
default_attributes 'c3x' => { 'rd_ed' => 'staging' }
override_attributes 'c3x' => { 'ro_eo' => 'staging' }
cookbook_versions 'repo' => '~> 1.2'

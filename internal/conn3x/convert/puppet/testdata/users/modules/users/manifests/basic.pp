# Every attribute that converts, on a host with no c3x users or groups:
# uid and gid as numbers and as text, a primary group by name, groups,
# home, shell, comment, a system user and group, and managehome true and
# left to its default.
class users::basic {
  group { 'c3xgrp': ensure => present, gid => 4200 }
  group { 'c3xtext': ensure => present, gid => '4203' }
  group { 'c3xextra': ensure => present }
  group { 'c3xsysgrp': ensure => present, system => true }
  user { 'c3xfull':
    ensure     => present,
    uid        => 4201,
    gid        => 'c3xgrp',
    groups     => ['c3xextra', 'c3xtext'],
    home       => '/srv/c3xfull',
    shell      => '/bin/false',
    comment    => 'Fixture user',
    managehome => true,
  }
  user { 'c3xtextuid': ensure => present, uid => '4202' }
  user { 'c3xplain': ensure => present }
  user { 'c3xsys': ensure => present, system => true }
}

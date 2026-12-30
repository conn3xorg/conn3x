# With path, Puppet looks the command's first word up on it, so a shell
# builtin with no program of its name fails.
class guards::builtin {
  exec { 'export A=1; echo builtin >> /srv/conn3x-fixture/log': path => '/usr/bin:/bin', creates => '/srv/conn3x-fixture/missing' }
  exec { '/bin/echo after >> /srv/conn3x-fixture/log': creates => '/srv/conn3x-fixture/missing' }
}

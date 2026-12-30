# Puppet unsets HOME, USER and LOGNAME, as root and as another user.
class guards::home {
  exec { 'root':
    command => '/bin/sh -c "echo root $(id -un) HOME=$HOME USER=$USER LOGNAME=$LOGNAME >> /srv/conn3x-fixture/log"',
    creates => '/srv/conn3x-fixture/missing',
  }
  exec { 'nobody':
    command => '/bin/sh -c "echo nobody $(id -un) HOME=$HOME USER=$USER LOGNAME=$LOGNAME >> /srv/conn3x-fixture/log"',
    user    => 'nobody',
    creates => '/srv/conn3x-fixture/missing',
  }
}

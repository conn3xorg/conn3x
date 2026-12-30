# Fails twice, then succeeds: tries => 3 runs it three times.
class guards::tries {
  exec { 'tries':
    command   => "/bin/sh -c 'echo try >> /srv/conn3x-fixture/log; test \$(wc -l < /srv/conn3x-fixture/log) -ge 3'",
    creates   => '/srv/conn3x-fixture/missing',
    tries     => 3,
    try_sleep => 1,
  }
}

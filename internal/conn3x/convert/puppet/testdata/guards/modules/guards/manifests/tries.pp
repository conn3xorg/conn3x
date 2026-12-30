# Fails twice, then succeeds: tries => 3 runs it three times, and checks
# its guard, which logs, once.
class guards::tries {
  exec { 'tries':
    command   => "/bin/sh -c 'echo try >> /srv/conn3x-fixture/log; test \$(grep -c try /srv/conn3x-fixture/log) -ge 3'",
    unless    => "/bin/sh -c 'echo guard >> /srv/conn3x-fixture/log; exit 1'",
    tries     => 3,
    try_sleep => 1,
  }
}

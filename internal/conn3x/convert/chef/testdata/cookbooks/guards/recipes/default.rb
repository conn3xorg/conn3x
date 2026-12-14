# Each resource appends its name to the log when it runs, so the log says
# which guard combinations Chef ran and which it skipped. Guards here read
# only what's the same on every host the tests run on.

# Any not_if that succeeds, or any only_if that fails, skips it.
execute 'g01' do
  command 'echo g01 >> /srv/conn3x-fixture/log'
  not_if 'true'
end

execute 'g02' do
  command 'echo g02 >> /srv/conn3x-fixture/log'
  not_if 'false'
end

execute 'g03' do
  command 'echo g03 >> /srv/conn3x-fixture/log'
  only_if 'true'
end

execute 'g04' do
  command 'echo g04 >> /srv/conn3x-fixture/log'
  only_if 'false'
end

execute 'g05' do
  command 'echo g05 >> /srv/conn3x-fixture/log'
  not_if 'false'
  not_if 'true'
end

execute 'g06' do
  command 'echo g06 >> /srv/conn3x-fixture/log'
  not_if 'false'
  not_if 'false'
end

execute 'g07' do
  command 'echo g07 >> /srv/conn3x-fixture/log'
  only_if 'true'
  only_if 'false'
end

execute 'g08' do
  command 'echo g08 >> /srv/conn3x-fixture/log'
  only_if 'true'
  only_if 'true'
end

execute 'g09' do
  command 'echo g09 >> /srv/conn3x-fixture/log'
  not_if 'false'
  only_if 'true'
end

execute 'g10' do
  command 'echo g10 >> /srv/conn3x-fixture/log'
  not_if 'true'
  only_if 'true'
end

execute 'g11' do
  command 'echo g11 >> /srv/conn3x-fixture/log'
  not_if 'false'
  only_if 'false'
end

execute 'g12' do
  command 'echo g12 >> /srv/conn3x-fixture/log'
  not_if 'false'
  only_if 'true'
  only_if 'true'
end

# creates skips it too, whatever the guards say.
execute 'g13' do
  command 'echo g13 >> /srv/conn3x-fixture/log'
  creates '/'
  not_if 'false'
end

execute 'g14' do
  command 'echo g14 >> /srv/conn3x-fixture/log'
  creates '/nonexistent-conn3x'
  only_if 'true'
end

execute 'g15' do
  command 'echo g15 >> /srv/conn3x-fixture/log'
  creates '/'
end

execute 'g16' do
  command 'echo g16 >> /srv/conn3x-fixture/log'
  not_if "test 'a b' = \"a b\""
end

# A guard runs in /, unless it, or an execute it inherits from, sets cwd.
execute 'g17' do
  command 'echo g17 >> /srv/conn3x-fixture/log'
  only_if 'test "$(pwd)" = /'
end

execute 'g18' do
  command 'echo g18 >> /srv/conn3x-fixture/log'
  not_if 'test "$(pwd)" = /tmp', cwd: '/tmp'
end

execute 'g19' do
  command 'echo g19 >> /srv/conn3x-fixture/log'
  cwd '/tmp'
  only_if 'test "$(pwd)" = /tmp'
end

execute 'g20' do
  command 'echo g20 >> /srv/conn3x-fixture/log'
  cwd '/tmp'
  only_if 'test "$(pwd)" = /', cwd: '/'
end

bash 'g21' do
  code 'echo g21 >> /srv/conn3x-fixture/log'
  cwd '/tmp'
  only_if 'test "$(pwd)" = /'
end

execute 'g22' do
  command 'echo g22 >> /srv/conn3x-fixture/log'
  cwd '/tmp'
  guard_interpreter :default
  only_if 'test "$(pwd)" = /'
end

# An execute's guard inherits its environment, as an unless does, unless
# guard_interpreter is :default, as it is for bash. A guard's own
# environment replaces the resource's.
execute 'g23' do
  command 'echo g23 >> /srv/conn3x-fixture/log'
  environment 'G' => '1'
  not_if 'test "$G" = 1'
end

execute 'g24' do
  command 'echo g24 >> /srv/conn3x-fixture/log'
  environment 'G' => '1'
  guard_interpreter :default
  not_if 'test "$G" = 1'
end

bash 'g25' do
  code 'echo g25 >> /srv/conn3x-fixture/log'
  environment 'G' => '1'
  not_if 'test "$G" = 1'
end

execute 'g26' do
  command 'echo g26 >> /srv/conn3x-fixture/log'
  environment 'G' => '1'
  guard_interpreter :default
  not_if 'test "$G" = 1', environment: { 'G' => '1' }
end

execute 'g27' do
  command 'echo g27 >> /srv/conn3x-fixture/log'
  environment 'G' => '1'
  only_if 'test "$G$H" = 2', environment: { 'H' => '2' }
end

# guard_interpreter :bash runs the guard with bash, and it inherits the
# resource's cwd and environment.
execute 'g28' do
  command 'echo g28 >> /srv/conn3x-fixture/log'
  guard_interpreter :bash
  only_if '[[ -n "$BASH_VERSION" ]]'
end

bash 'g29' do
  code 'echo g29 >> /srv/conn3x-fixture/log'
  environment 'G' => '1'
  cwd '/tmp'
  guard_interpreter :bash
  not_if 'test "$G" = 1 && test "$(pwd)" = /tmp'
end

# An execute's guard runs as its user; a bash's, with :default, as root.
execute 'g30' do
  command 'echo g30 >> /srv/conn3x-fixture/log'
  user 'nobody'
  only_if 'test "$(id -un)" != nobody'
end

bash 'g31' do
  code 'echo g31 >> /srv/conn3x-fixture/log'
  user 'nobody'
  only_if 'test "$(id -un)" != nobody'
end

bash 'g32' do
  code <<~EOH
    echo g32 >> /srv/conn3x-fixture/log
  EOH
  only_if 'test -d /'
end

# A plain string command, with && and a variable in it: through a shell,
# both lines are logged, and $0 says which shell.
execute 'shell' do
  command 'echo "$0" >> "$OUT" && echo second >> "$OUT"'
  environment 'OUT' => '/srv/conn3x-fixture/log'
  creates '/nonexistent-conn3x'
end

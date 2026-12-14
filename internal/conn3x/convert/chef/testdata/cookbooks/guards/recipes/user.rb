# Who the command runs as, and whether HOME is that user's own home.
execute 'user' do
  command 'echo "$(id -un) $([ "$HOME" = "$(getent passwd nobody | cut -d: -f6)" ] && echo own-home || echo "HOME=$HOME")" >> /srv/conn3x-fixture/log'
  user 'nobody'
  creates '/nonexistent-conn3x'
end

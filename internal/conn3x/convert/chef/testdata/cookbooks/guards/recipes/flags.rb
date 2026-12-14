# The middle line fails. Run with -e, bash stops there and the run fails;
# without it, bash goes on, and the log says which flags were set.
bash 'flags' do
  code <<-EOH
    echo first >> "$OUT"
    false
    echo "after false" >> "$OUT"
    set -o | grep -E '^(errexit|nounset|pipefail|posix|xtrace)[[:space:]]' | tr -s ' \t' ' ' >> "$OUT"
  EOH
  environment 'OUT' => '/srv/conn3x-fixture/log'
  creates '/nonexistent-conn3x'
end

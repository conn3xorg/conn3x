# What each command sees: its directory, PATH and environment, and the
# words an array gives the program.
class guards::run {
  $log = '/srv/conn3x-fixture/log'
  $missing = '/srv/conn3x-fixture/missing'
  exec { 'no_cwd': command => "/bin/sh -c 'echo no_cwd \$(pwd) >> ${log}'", creates => $missing }
  exec { 'cwd': command => "/bin/pwd >> ${log}", cwd => '/etc', creates => $missing }
  exec { 'path': command => "echo path \$PATH >> ${log}", path => ['/usr/bin', '/bin'], creates => $missing }
  exec { 'path_string': command => "printf 'path_string %s\\n' \"\$PATH\" >> ${log}", path => '/bin:/usr/bin', creates => $missing }
  exec { 'env': command => "/bin/sh -c 'echo env \$A \$B >> ${log}'", environment => ['A=1', 'B=two words=x'], creates => $missing }
  exec { 'env_path': command => "/bin/sh -c 'echo env_path \$PATH >> ${log}'", path => '/usr/bin:/bin', environment => ['PATH=/bin'], creates => $missing }
  exec { 'array': command => ['/bin/sh', '-c', "echo array \"\$1\" \"\$2\" >> ${log}", 'sh', 'a b', '$HOME;'], creates => $missing }
  exec { 'shell': command => "echo shell >> ${log}", provider => shell, creates => $missing }
}

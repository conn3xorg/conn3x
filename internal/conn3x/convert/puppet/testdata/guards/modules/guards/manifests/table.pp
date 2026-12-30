# Each exec logs its title when it runs. T and F are guards that succeed
# and fail; /srv/conn3x-fixture/there exists and missing doesn't.
class guards::table {
  $t = '/bin/sh -c "exit 0"'
  $f = '/bin/sh -c "exit 1"'
  $log = '>> /srv/conn3x-fixture/log'
  exec { 'u_t': command => "/bin/echo u_t ${log}", unless => $t }
  exec { 'u_f': command => "/bin/echo u_f ${log}", unless => $f }
  exec { 'o_t': command => "/bin/echo o_t ${log}", onlyif => $t }
  exec { 'o_f': command => "/bin/echo o_f ${log}", onlyif => $f }
  exec { 'uu_ft': command => "/bin/echo uu_ft ${log}", unless => [$f, $t] }
  exec { 'uu_ff': command => "/bin/echo uu_ff ${log}", unless => [$f, $f] }
  exec { 'u_f_oo_tf': command => "/bin/echo u_f_oo_tf ${log}", unless => $f, onlyif => [$t, $f] }
  exec { 'u_f_oo_tt': command => "/bin/echo u_f_oo_tt ${log}", unless => $f, onlyif => [$t, $t] }
  exec { 'u_t_o_t': command => "/bin/echo u_t_o_t ${log}", unless => $t, onlyif => $t }
  exec { 'c_there_u_f': command => "/bin/echo c_there_u_f ${log}", creates => '/srv/conn3x-fixture/there', unless => $f }
  exec { 'c_missing_u_f': command => "/bin/echo c_missing_u_f ${log}", creates => '/srv/conn3x-fixture/missing', unless => $f }
  exec { 'c_missing_o_f': command => "/bin/echo c_missing_o_f ${log}", creates => '/srv/conn3x-fixture/missing', onlyif => $f }
  exec { 'c_there': command => "/bin/echo c_there ${log}", creates => '/srv/conn3x-fixture/there' }
  exec { 'c_missing': command => "/bin/echo c_missing ${log}", creates => '/srv/conn3x-fixture/missing' }
  exec { 'none': command => "/bin/echo none ${log}" }
  # The guards run in cwd, with path's PATH and with environment.
  exec { 'cwd_guard': command => "/bin/echo cwd_guard ${log}", cwd => '/etc', unless => '/bin/sh -c "test \"$(pwd)\" = /etc"' }
  exec { 'path_guard': command => "/bin/echo path_guard ${log}", path => '/usr/bin:/bin', unless => 'sh -c "test \"$PATH\" = /usr/bin:/bin"' }
  exec { 'env_guard': command => "/bin/echo env_guard ${log}", environment => 'G=yes', unless => '/bin/sh -c "test \"$G\" = yes"' }
}

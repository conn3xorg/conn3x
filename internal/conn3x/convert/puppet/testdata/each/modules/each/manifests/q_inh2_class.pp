# Reads each::q_inh2's $b while its lambda runs.
class each::q_inh2_class {
  file { '/srv/conn3x-fixture/a': content => "<${each::q_inh2::b}>" }
}

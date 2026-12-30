# Entries in /etc/hosts, which puppet.gen.sh starts with a c3x-gone
# entry and a c3x-two entry with another address.
class jobs::hosts {
  host { 'c3x-one.example':
    ip           => '192.0.2.1',
    host_aliases => ['c3x-one', 'one'],
    comment      => 'the first',
  }
  host { 'c3x-two':
    ip => '192.0.2.2',
  }
  host { 'c3x-gone':
    ensure => absent,
  }
}

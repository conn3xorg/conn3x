# Converted from the Ansible role setfact by conn3x convert ansible.
# Search for TODO(convert) to find what still needs a person.

circuit "setfact" {
  hosts = var.hosts

  ssh {
    user             = var.ssh_user
    port             = var.ssh_port
    private_key_file = var.ssh_private_key_file
    known_hosts_file = var.ssh_known_hosts_file
    become           = var.ssh_become
  }

  step "before_the_set_fact_the_default" {
    directory {
      path = var.setfact_marker
    }
  }

  # TODO(convert): Task "Red Hat 10 and later pick their own." (tasks/main.yml line 7) uses the set_fact module, which has no Conn3x equivalent yet.
  #   - name: Red Hat 10 and later pick their own.
  #     set_fact: (secret left out; see the playbook)
  #     when: ansible_facts.os_family == 'RedHat' and ansible_facts.distribution_major_version | int >= 10

  # TODO(convert): Task "After it, the set_fact's value where it held." (tasks/main.yml line 12) path reads "setfact_marker" after a set_fact of it that stays for review, so its value here isn't known.
  #   - name: After it, the set_fact's value where it held.
  #     file:
  #       path: "{{ setfact_marker }}-after"
  #       state: directory

  # TODO(convert): Task "Pick the tool on Ubuntu." (tasks/setup-Debian.yml line 2) uses the set_fact module, which has no Conn3x equivalent yet.
  #   - name: Pick the tool on Ubuntu.
  #     set_fact: (secret left out; see the playbook)
  #     when:
  #       - ansible_facts.distribution == 'Ubuntu'
  #       - ansible_os_family == 'Debian'

  # TODO(convert): Task "Record the tool." (tasks/setup-Debian.yml line 7) content reads "setfact_tool" after a set_fact of it that stays for review, so its value here isn't known.
  #   - name: Record the tool.
  #     copy:
  #       dest: /etc/setfact-tool
  #       content: "{{ setfact_tool }}\n"
  #     when: ansible_os_family == 'Debian'

  # TODO(convert): Task "Pick the tool." (tasks/setup-RedHat.yml line 2) uses the set_fact module, which has no Conn3x equivalent yet.
  #   - name: Pick the tool.
  #     set_fact: (secret left out; see the playbook)
  #     when: ansible_os_family == 'RedHat'

  # TODO(convert): Task "Record the tool." (tasks/setup-RedHat.yml line 6) content reads "setfact_tool" after a set_fact of it that stays for review, so its value here isn't known.
  #   - name: Record the tool.
  #     copy:
  #       dest: /etc/setfact-tool
  #       content: "{{ setfact_tool }}\n"
  #     when: ansible_os_family == 'RedHat'
}

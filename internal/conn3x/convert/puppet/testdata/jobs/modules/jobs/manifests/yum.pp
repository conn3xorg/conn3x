# A dnf repository whose key is the module's files/c3x.asc, put in place
# by the file before it. The host doesn't resolve, and nothing reads the
# repository.
class jobs::yum {
  file { '/etc/pki/rpm-gpg/c3x.asc':
    source => 'puppet:///modules/jobs/c3x.asc',
    mode   => '0644',
  }
  yumrepo { 'c3xrepo':
    baseurl  => 'https://c3x.invalid/el/$releasever/$basearch',
    gpgkey   => 'file:///etc/pki/rpm-gpg/c3x.asc',
    gpgcheck => 1,
    descr    => 'Conn3x fixture',
    priority => 10,
  }
}

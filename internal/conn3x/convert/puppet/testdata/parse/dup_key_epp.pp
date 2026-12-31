class dup_key_epp {
  file { '/tmp/t':
    content => epp('m/t.epp', {
      'n' => 1,
      'x' => 2,
      "n" => 3,
    }),
  }
}

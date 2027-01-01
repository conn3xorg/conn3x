class dup_key_splat {
  file { "/a":
    * => {
      mode => "0644",
      mode => "0600",
    },
  }
}

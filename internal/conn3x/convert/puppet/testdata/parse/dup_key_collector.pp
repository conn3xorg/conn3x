class dup_key_collector {
  File <| |> {
    content => {
      a => 1,
      a => 2,
    },
  }
}

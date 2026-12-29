define order::thing (String $suffix = 'inner') {
  notify { "${title}-${suffix}": }
  notify { "${name}-second": }
}

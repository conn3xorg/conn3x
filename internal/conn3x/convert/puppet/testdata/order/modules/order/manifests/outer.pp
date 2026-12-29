class order::outer {
  notify { 'outer': }
  contain order::inner_contained
  include order::inner_included
}

include ctl::top_a

node 'WEB3.Example.com', 'web4.example.com' {
  include ctl::web
}

node /^db/ {
  include ctl::dbwide
}

node /^db\d+/ {
  include ctl::db
}

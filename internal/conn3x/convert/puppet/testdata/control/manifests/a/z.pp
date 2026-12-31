include ctl::top_z

node default {
  include ctl::fallback
}

node 'app1' {
  include ctl::app
}

node 'multi1.example.com' {
  include ctl::web
  contain ctl::extra
  require ctl::top_a
}

include ctl::top_a_b

node 'web1.example.com' {
  include ctl::web
}

node /^web\d+\.example\.com$/ {
  include ctl::webre
}

node /^n[0-9[a-f]]$/ {
  include re::a
}

node /^p\h+$/ {
  include re::b
}

node /(?i)^UP/ {
  include re::c
}

node /^q++r$/ {
  include re::d
}

node /^web\d{2}?$/ {
  include re::f
}

node default {
  include re::e
}

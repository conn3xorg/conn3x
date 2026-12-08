role: db
pkg_name: postgresql
app:
  tags: []
db:
  api_token: tok-db1
  name: main
  replicas: 2
  ratio: 0.5
  primary: true
  backup: null

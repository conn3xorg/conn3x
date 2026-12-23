resource "test_instance" "foo" {
  ami = "bar"
}

resource "test_instance" "baz" {
  ami = test_instance.foo.id
}

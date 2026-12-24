resource "test_instance" "fast" {
  count = 40
  ami   = "fast"
}

resource "test_instance" "slow" {
  count      = 4
  ami        = "bar"
  depends_on = [test_instance.fast]
}

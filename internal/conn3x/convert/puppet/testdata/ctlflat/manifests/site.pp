# Each node tests one way Hiera classifies nodes; puppet.gen.sh ctlhiera
# records what OpenVox gives each.
node 'web1' {
  lookup('classes', Array[String], 'unique', []).include
}
node 'web2' {
  lookup('classes', Array[String], 'unique', []).include
}
node 'web3' {
  lookup('classes').include
}

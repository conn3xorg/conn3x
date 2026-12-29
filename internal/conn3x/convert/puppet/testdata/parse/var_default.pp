# A type in a variable, then that variable as a resource default.
$t = Notify
$t { message => "from default" }
notify { "vd": }

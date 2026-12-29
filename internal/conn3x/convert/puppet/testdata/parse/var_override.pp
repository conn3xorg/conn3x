# A reference in a variable, then that variable as an override.
notify { "vo": message => "orig" }
$r = Notify["vo"]
$r { message => "overridden" }

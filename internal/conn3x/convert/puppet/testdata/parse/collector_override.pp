# A collector with an override, which Puppet takes.
notify { "vc": message => "orig" }
Notify <| title == "vc" |> { message => "collected" }

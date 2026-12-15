name 'inner'
description 'A role in Ruby, nested in outer and in inner2.'
run_list 'recipe[repo::c]', 'recipe[repo::a]'
default_attributes 'c3x' => { 'nest' => 'inner', 'arr' => ['inner'] }

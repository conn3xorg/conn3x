name 'symr'
run_list 'recipe[repo::sym]'
default_attributes 'c3x' => { 'sym' => :on }

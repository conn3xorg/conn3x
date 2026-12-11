name 'web'
description 'Web servers'
run_list 'recipe[nginx]', 'recipe[app::users]'
env_run_lists 'production' => ['recipe[nginx]'], '_default' => []
default_attributes 'nginx' => { 'workers' => 8 }
override_attributes(
  'nginx' => {
    'port' => 8080,
  }
)

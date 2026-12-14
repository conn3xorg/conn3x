# :unlock on a user created with no password.
user 'c3xnopass' do
  action [:create, :unlock]
end

# A defined type's instance named by name => as another's title.
class dupes::define_name {
  dupes::d { 'c3xdupe2': name => 'c3xdupe' }
  dupes::d { 'c3xdupe': }
}

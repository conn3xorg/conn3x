# The ways a tag of a template() trims text: a <% %> alone on its line
# keeps its line break, -%> takes the one after any tag, <%- takes the
# spaces and tabs before it only from the start of a line or after a
# tag; comments; <%% writes <% and leaves what follows
# as text; %%> in text stays.
class templates::erb_trim {
  $on = true
  file { '/srv/conn3x-fixture/erb_trim': content => template('templates/erb_trim.erb') }
}

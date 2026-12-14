name 'attrs'
version '0.1.0'
license 'MPL-2.0'
# Declared out of name order: Chef loads dependencies by name, at
# every level, so attrszz sets who last, and attrscc, which attrsbb
# declares before attrsaa, sets nested last.
depends 'attrsmm'
depends 'attrszz'
depends 'attrsdep'
depends 'attrsbb'

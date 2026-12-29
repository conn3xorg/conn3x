# Arrows each way, between references, declarations and arrays.
class order::arrows {
  notify { 'r0': }
  notify { 'r1': }
  notify { 'r2': }
  notify { 'r3': }
  Notify['r3'] -> Notify['r1']
  Notify['r2'] <- Notify['r3']
  [Notify['r4'], Notify['r5']] ~> Notify['r0']
  notify { 'r4': } -> notify { 'r5': }
  Notify['r6'] <~ Notify['r2']
  notify { 'r6': subscribe => Notify['r5'] }
  notify { ['r7', 'r8']: notify => Notify['r1'] }
}

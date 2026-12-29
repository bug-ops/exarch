import ExarchTest.Domain

/-!
# Names the domain of `run` leaves out

Non-ASCII names and link targets, whose folding against the banned names the model does not
know, and the empty entry name (spec 032 FR-007, #1576).
-/

namespace ExarchTest.DomainNames

open ExarchTest.Domain

#guard unmodeled keep "[{\"name\":\".ſsh/x\",\"kind\":\"file\",\"content\":\"x\"}]" == some true
#guard unmodeled keep "[{\"name\":\"ä.txt\",\"kind\":\"file\",\"content\":\"x\"}]" == some true
#guard unmodeled keep "[{\"name\":\"a\",\"kind\":\"symlink\",\"target\":\"ä\"}]" == some true
#guard unmodeled keep "[{\"name\":\"a\",\"kind\":\"hardlink\",\"target\":\"ä\"}]" == some true
#guard unmodeled keep "[{\"name\":\"\",\"kind\":\"dir\"}]" == some true

-- The root directory entry stays inside the domain.
#guard unmodeled keep "[{\"name\":\"./\",\"kind\":\"dir\"}]" == some false

end ExarchTest.DomainNames

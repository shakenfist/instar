"""Integration tests for reading a differencing VHD or VHDX chain.

A differencing image is one whose content lives partly in a parent
file. instar composes such a chain for the operations that read
through the guest chain walker -- `convert`, `dd`, `compare`, `bench`
and `rebase` -- and declines it for the ones that do not: `map`,
`measure` and `check` read one image on its own and refuse a
differencing source by name rather than returning a wrong answer.

So this suite has two halves, and they are here together on purpose.
A user meets both in one session, and the policy only makes sense read
whole.

**What now composes.** `instar convert` of each real chain is compared
with the recorded composition of that chain, byte for byte over the
whole file. The expectation is not instar's: the three
`*-composed.raw` fixtures were written by
`scripts/create-vhd-testdata.sh` out of the same sector patterns it
wrote into the parents and children, so nothing in the read path under
test contributed a byte of them.

**What is still refused, and why that is narrower than it was.** The
guest refuses a differencing child only when its own chain holds no
device behind it, which is the case where the sectors the child leaves
to its parent have nowhere to come from. The fixtures with a parent
reference and a parent beside them compose; `vhd-differencing`, whose
disk type says differencing and whose parent name is empty, has no
parent to compose and is refused by name. So does a child whose chain
is one image long inside a device array holding two -- which is
exactly how `compare child.vhd other.raw` lays its arguments out, and
why composing against "the next device in the array" would read an
unrelated image as the parent (issue #614).

Two of the properties asserted here used to be defects, and the
assertions are shaped by them:

* `instar convert -O raw` on a differencing VHD exited 0 and wrote a
  file composed as though the parent's sectors were zero (issue #547).
  That is why the refusal tests assert the non-zero exit *and* the
  absence of the output file, and why the composition tests compare
  the whole file rather than a prefix: zeros in place of a parent's
  sectors are invisible to a spot check at offset 0.
* `instar compare` on a differencing VHDX reported "Content mismatch
  at offset 0!" -- an undiagnosed generic failure with no hint that a
  parent was involved (issue #548). `test_compare_self_is_refused_not_
  mismatch` asserts that string never comes back for a source that is
  refused.

`DifferencingTestBase` -- in `helpers/differencing.py`, beside the
shared fixture tables: the two expected refusal messages, and the
per-op runners this suite needs beyond the ones in `base.py`.
"""

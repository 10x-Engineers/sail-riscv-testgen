// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================

// Mapping of csr addresses to their names.

val csr_name_map : csreg <-> string

scattered mapping csr_name_map

function csr_name(csr : csreg) -> string = csr_name_map(csr)
overload to_str = {csr_name}

// returns whether a CSR exists
//
// Not `scattered`, unlike the others below: Sail's scattered-function-clause
// merging synthesizes an internal argument-combining tuple for any merged
// function with >=2 parameters, and that synthesis has a real compiler bug
// (isla-sail sees two different, inconsistent names for the same synthetic
// variable — see PROGRESS.md, "underscore/wildcard-tuple-parameter naming
// bug"). All ~205 clauses (across 17 files) were consolidated by hand into
// one plain function with an explicit `match`, in `postlude/csr_end.sail`,
// preserving their original relative order (first-match-wins, same as
// scattered-function resolution) and exact per-clause behavior.
val is_CSR_accessible : (csreg, Privilege, CSRAccessType) -> bool

// returns the value of the CSR if it is defined
// Not `scattered` — consolidated the same way as is_CSR_accessible/write_CSR
// (see above). read_CSR is single-argument, so it never hit the
// tuple-naming bug itself, but consolidating it anyway lets the solver
// resolve a concrete CSR address straight to one match arm instead of
// through scattered-clause path-joining — needed to unblock PMP CSR
// reads, which otherwise reach isla-lib with a symbolic vector index into
// pmpcfg_n (a struct-typed vector) and hit a real isla-lib primop gap.
// See PMP_PLAN.md.
val read_CSR : csreg -> xlenbits

// returns new value (after legalisation) if the CSR is defined,
// otherwise a unit value indicating an illegal instruction.
// Not `scattered` — see is_CSR_accessible above; same reason, same fix.
val write_CSR : (csreg, xlenbits) -> result(xlenbits, unit)

// returns whether a virtual instruction exception has occurred
// Not `scattered` — see is_CSR_accessible above; same reason, same fix.
val is_CSR_exception_virtual : (csreg, Privilege, CSRAccessType) -> bool

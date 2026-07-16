// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================

// Note: virtaddr includes physical addresses when address translation is disabled.
// It is used where the address would be virtual if address translation is active.
type physaddrbits = bits(physaddrbits_len)

let physaddrbits_len = sizeof(physaddrbits_len)

newtype physaddr = Physaddr : physaddrbits
newtype virtaddr = Virtaddr : xlenbits

// Destructured in the body, not the parameter list: see split_access_utils.sail
// (is_aligned_paddr/is_aligned_vaddr) for why.
function bits_of_physaddr(pa : physaddr) -> physaddrbits = { let Physaddr(paddr) = pa; paddr }

function bits_of_virtaddr(va : virtaddr) -> xlenbits = { let Virtaddr(vaddr) = va; vaddr }

function sub_virtaddr_xlenbits(va : virtaddr, offset : xlenbits) -> virtaddr = { let Virtaddr(addr) = va; Virtaddr(addr - offset) }

overload operator - = { sub_virtaddr_xlenbits }

overload bits_of = { bits_of_physaddr, bits_of_virtaddr }

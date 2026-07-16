// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================
// Sstc - supervisor time compare
mapping clause csr_name_map = 0x14D  <-> "stimecmp"
mapping clause csr_name_map = 0x15D  <-> "stimecmph"

// Not private: called from is_CSR_accessible in postlude/csr_end.sail now
// that it's a consolidated plain function rather than a scattered clause
// defined locally in this module (see csr_begin.sail).
function is_stimecmp_accessible(priv : Privilege) -> bool =
  currentlyEnabled(Ext_S) & currentlyEnabled(Ext_Sstc) &
  (match priv {
    Machine           => true,
    Supervisor        => mcounteren[TM] == 0b1 & menvcfg[STCE] == 0b1,
    User              => false,
    VirtualSupervisor => mcounteren[TM] == 0b1 & menvcfg[STCE] == 0b1,
                         /* TODO: & hcounteren[TM] == 0b1 & henvcfg[STCE] == 0b1 */
    VirtualUser       => false,
  })




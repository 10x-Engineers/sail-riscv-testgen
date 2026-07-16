// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================

// ***************************************************************
// Floating point register file and accessors for F, D extensions
// Floating point CSR and accessors
// ***************************************************************

// Original version written by Rishiyur S. Nikhil, Sept-Oct 2019

// ***************************************************************

function clause currentlyEnabled(Ext_F) = hartSupports(Ext_F) & (misa[F] == 0b1) & (mstatus[FS] != 0b00) & currentlyEnabled(Ext_Zicsr)
function clause currentlyEnabled(Ext_D) = hartSupports(Ext_D) & (misa[D] == 0b1) & (mstatus[FS] != 0b00) & flen >= 64 & currentlyEnabled(Ext_Zicsr)
function clause currentlyEnabled(Ext_Zfinx) = hartSupports(Ext_Zfinx) & currentlyEnabled(Ext_Zicsr) & is_zfinx_enabled_by_stateen()

// Floating Point CSRs
mapping clause csr_name_map = 0x001  <-> "fflags"
mapping clause csr_name_map = 0x002  <-> "frm"
mapping clause csr_name_map = 0x003  <-> "fcsr"

// These should ideally also check `xstateen.FCSR`, but due to module
// interdependency issues, that is handled by `stateen_allows_CSR_access`.




// ***************************************************************

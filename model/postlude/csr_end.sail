// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================

mapping clause csr_name_map = reg <-> hex_bits_12(reg)
end csr_name_map

// Not `scattered` — see the comment on its `val` declaration in
// core/csr_begin.sail. 97 clauses extracted from 16 files, consolidated in
// original program order (first-match-wins, same as scattered-function
// resolution).
function read_CSR(csr : csreg) -> xlenbits = {
  match csr {
    // core/sys_regs.sail
    0x301 => misa.bits,
    0x300 => mstatus.bits[xlen - 1 .. 0],
    0x310 if xlen == 32 => mstatus.bits[63 .. 32],
    0x747 => mseccfg.bits[xlen - 1 .. 0],
    0x757 if xlen == 32 => mseccfg.bits[63 .. 32],
    0x30A => menvcfg.bits[xlen - 1 .. 0],
    0x31A if xlen == 32 => menvcfg.bits[63 .. 32],
    0x10A => read_senvcfg().bits[xlen - 1 .. 0],
    0x342 => mcause.bits,
    0x343 => mtval,
    0x340 => mscratch,
    0x106 => zero_extend(scounteren.bits),
    0x306 => zero_extend(mcounteren.bits),
    0x320 => zero_extend(mcountinhibit.bits),
    0xF11 => zero_extend(mvendorid),
    0xF12 => marchid,
    0xF13 => mimpid,
    0xF14 => mhartid,
    0xF15 => mconfigptr,
    0x100 => lower_mstatus(mstatus).bits[xlen - 1 .. 0],
    0x140 => sscratch,
    0x142 => scause.bits,
    0x143 => stval,
    0x7a0 => ~(tselect),  // this indicates we don't have any trigger support

    // core/interrupt_regs.sail
    0x304 => mie.bits,
    0x344 => read_mip(ExcludePlatformInterrupts).bits,
    0x302 => medeleg.bits[xlen - 1 .. 0],
    0x312 if xlen == 32 => medeleg.bits[63 .. 32],
    0x303 => mideleg.bits,
    0x144 => read_sip(ExcludePlatformInterrupts).bits,
    0x104 => lower_mie(mie, mideleg).bits,

    // exceptions/sys_exceptions.sail
    0x105 => get_stvec(),
    0x141 => get_xepc(Supervisor),
    0x305 => get_mtvec(),
    0x341 => get_xepc(Machine),

    // pmp/pmp_regs.sail
    0x3A @ idx : bits(4) if idx[0] == 0b0 | xlen == 32 => pmpReadCfgReg(unsigned(idx)),
    0x3B @ idx : bits(4) => pmpReadAddrReg(unsigned(0b00 @ idx)),
    0x3C @ idx : bits(4) => pmpReadAddrReg(unsigned(0b01 @ idx)),
    0x3D @ idx : bits(4) => pmpReadAddrReg(unsigned(0b10 @ idx)),
    0x3E @ idx : bits(4) => pmpReadAddrReg(unsigned(0b11 @ idx)),

    // sys/vmem.sail
    0x180 => satp,

    // extensions/FD/fdext_control.sail
    0x001 => zero_extend(fcsr[FFLAGS]),
    0x002 => zero_extend(fcsr[FRM]),
    0x003 => zero_extend(fcsr.bits),

    // extensions/V/vext_regs.sail
    0x008 => vstart,
    0x009 => zero_extend(vcsr[vxsat]),
    0x00A => zero_extend(vcsr[vxrm]),
    0x00F => zero_extend(vcsr.bits),
    0xC20 => vl,
    0xC21 => vtype.bits,
    0xC22 => VLENB,

    // extensions/K/zkr_control.sail
    0x015 => read_seed_csr(),

    // extensions/Zihpm/zihpm.sail
    0b0011001 /* 0x320 */ @ index : bits(5) if unsigned(index) >= 3 => read_mhpmevent(hpmidx_from_bits(index)),
    0b1011000 /* 0xB00 */ @ index : bits(5) if unsigned(index) >= 3 => read_mhpmcounter(hpmidx_from_bits(index)),
    0b1011100 /* 0xB80 */ @ index : bits(5) if xlen == 32 & unsigned(index) >= 3 => read_mhpmcounterh(hpmidx_from_bits(index)),
    0b1100000 /* 0xC00 */ @ index : bits(5) if unsigned(index) >= 3 => read_mhpmcounter(hpmidx_from_bits(index)),
    0b1100100 /* 0xC80 */ @ index : bits(5) if xlen == 32 & unsigned(index) >= 3 => read_mhpmcounterh(hpmidx_from_bits(index)),

    // extensions/Smcntrpmf/smcntrpmf.sail
    0x321 => mcyclecfg.bits[xlen - 1 .. 0],
    0x721 if xlen == 32 => mcyclecfg.bits[63 .. 32],
    0x322 => minstretcfg.bits[xlen - 1 .. 0],
    0x722 if xlen == 32 => minstretcfg.bits[63 .. 32],

    // extensions/Sscofpmf/sscofpmf.sail
    0b0111001 /* 0x720 */ @ index : bits(5) if xlen == 32 & unsigned(index) >= 3 => read_mhpmeventh(hpmidx_from_bits(index)),
    0xDA0 => zero_extend(get_scountovf(cur_privilege)),

    // extensions/Sstc/sstc.sail
    0x14D => stimecmp[xlen - 1 .. 0],
    0x15D if xlen == 32 => stimecmp[63 .. 32],

    // extensions/cfi/zicfiss_regs.sail
    0x011 => ssp,

    // extensions/Zicntr/zicntr_control.sail
    0xC00 => mcycle[(xlen - 1) .. 0],
    0xC01 => mtime[(xlen - 1) .. 0],
    0xC02 => minstret[(xlen - 1) .. 0],
    0xC80 if xlen == 32 => mcycle[63 .. 32],
    0xC81 if xlen == 32 => mtime[63 .. 32],
    0xC82 if xlen == 32 => minstret[63 .. 32],
    0xB00 => mcycle[(xlen - 1) .. 0],
    0xB02 => minstret[(xlen - 1) .. 0],
    0xB80 if xlen == 32 => mcycle[63 .. 32],
    0xB82 if xlen == 32 => minstret[63 .. 32],

    // extensions/Ssqosid/ssqosid.sail
    0x181 => srmcfg.bits,

    // extensions/Stateen/stateen_csrs.sail
    0x30C => mstateen0.bits[xlen - 1 .. 0],
    0x30D => mstateen1.bits[xlen - 1 .. 0],
    0x30E => mstateen2.bits[xlen - 1 .. 0],
    0x30F => mstateen3.bits[xlen - 1 .. 0],
    0x31C if xlen == 32 => mstateen0.bits[63 .. 32],
    0x31D if xlen == 32 => mstateen1.bits[63 .. 32],
    0x31E if xlen == 32 => mstateen2.bits[63 .. 32],
    0x31F if xlen == 32 => mstateen3.bits[63 .. 32],
    0x60C => (hstateen0.bits & get_hstateen_mask(0))[xlen - 1 .. 0],
    0x60D => (hstateen1.bits & get_hstateen_mask(1))[xlen - 1 .. 0],
    0x60E => (hstateen2.bits & get_hstateen_mask(2))[xlen - 1 .. 0],
    0x60F => (hstateen3.bits & get_hstateen_mask(3))[xlen - 1 .. 0],
    0x61C if xlen == 32 => (hstateen0.bits & get_hstateen_mask(0))[63 .. 32],
    0x61D if xlen == 32 => (hstateen1.bits & get_hstateen_mask(1))[63 .. 32],
    0x61E if xlen == 32 => (hstateen2.bits & get_hstateen_mask(2))[63 .. 32],
    0x61F if xlen == 32 => (hstateen3.bits & get_hstateen_mask(3))[63 .. 32],
    0x10C => { let mask = get_sstateen_mask(0); zero_extend(sstateen0.bits & mask[31..0]) },
    0x10D => { let mask = get_sstateen_mask(1); zero_extend(sstateen1.bits & mask[31..0]) },
    0x10E => { let mask = get_sstateen_mask(2); zero_extend(sstateen2.bits & mask[31..0]) },
    0x10F => { let mask = get_sstateen_mask(3); zero_extend(sstateen3.bits & mask[31..0]) },

    // Catch-all: should be impossible because is_CSR_accessible() should
    // have returned false first.
    csr => internal_error(__FILE__, __LINE__, "Read from CSR that does not exist: " ^ bits_str(csr)),
  }
}

// is_CSR_accessible, write_CSR, and is_CSR_exception_virtual are plain
// (non-scattered) functions defined below, consolidating what used to be
// ~205 `scattered function clause` definitions spread across 17 files. See
// the comments on their `val` declarations in core/csr_begin.sail for why:
// Sail's scattered-function-clause merging synthesizes an internal
// argument-combining tuple for any merged function with >=2 parameters, and
// that synthesis has a genuine isla-sail compiler bug (PROGRESS.md,
// "underscore/wildcard-tuple-parameter naming bug"). Order of match arms
// below is the exact original clause order (first-match-wins, same
// resolution semantics as scattered functions), so behavior is unchanged.

function is_CSR_accessible(csr : csreg, priv : Privilege, access_type : CSRAccessType) = {
  match (csr, priv, access_type) {
    (0x301, _, _) => true, // misa
    (0x300, _, _) => true, // mstatus
    (0x310, _, _) => xlen == 32, // mstatush
    (0x747, _, _) => currentlyEnabled(Ext_Zkr) | hartSupports(Ext_Zicfilp) | currentlyEnabled(Ext_Smmpm), // mseccfg
    (0x757, _, _) => (currentlyEnabled(Ext_Zkr) | hartSupports(Ext_Zicfilp)) & xlen == 32, // mseccfgh
    (0x30A, _, _) => currentlyEnabled(Ext_U), // menvcfg
    (0x31A, _, _) => currentlyEnabled(Ext_U) & (xlen == 32), // menvcfgh
    (0x10A, _, _) => currentlyEnabled(Ext_S), // senvcfg
    (0x342, _, _) => true, // mcause
    (0x343, _, _) => true, // mtval
    (0x340, _, _) => true, // mscratch
    (0x106, _, _) => currentlyEnabled(Ext_S), // scounteren
    (0x306, _, _) => currentlyEnabled(Ext_U), // mcounteren
    (0x320, _, _) => true, // mcountinhibit
    (0xf11, _, _) => true, // mvendorid
    (0xf12, _, _) => true, // marchdid
    (0xf13, _, _) => true, // mimpid
    (0xf14, _, _) => true, // mhartid
    (0xf15, _, _) => true, // mconfigptr
    (0x100, _, _) => currentlyEnabled(Ext_S), // sstatus
    (0x140, _, _) => currentlyEnabled(Ext_S), // sscratch
    (0x142, _, _) => currentlyEnabled(Ext_S), // scause
    (0x143, _, _) => currentlyEnabled(Ext_S), // stval
    (0x7a0, _, _) => true,
    (0x304, _, _) => true, // mie
    (0x344, _, _) => true, // mip
    (0x302, _, _) => currentlyEnabled(Ext_S), // medeleg
    (0x312, _, _) => currentlyEnabled(Ext_S) & xlen == 32, // medelegh
    (0x303, _, _) => currentlyEnabled(Ext_S), // mideleg
    (0x144, _, _) => currentlyEnabled(Ext_S), // sip
    (0x104, _, _) => currentlyEnabled(Ext_S), // sie
    (0x105, _, _) => currentlyEnabled(Ext_S), // stvec
    (0x141, _, _) => currentlyEnabled(Ext_S), // sepc
    (0x305, _, _) => true, // mtvec
    (0x341, _, _) => true, // mepc
    (0x3A @ idx : bits(4), _, _) => sys_pmp_count > 4 * unsigned(idx) & (idx[0] == 0b0 | xlen == 32),
    (0x3B @ idx : bits(4), _, _) => sys_pmp_count > unsigned(0b00 @ idx),
    (0x3C @ idx : bits(4), _, _) => sys_pmp_count > unsigned(0b01 @ idx),
    (0x3D @ idx : bits(4), _, _) => sys_pmp_count > unsigned(0b10 @ idx),
    (0x3E @ idx : bits(4), _, _) => sys_pmp_count > unsigned(0b11 @ idx),
    (0x008, _, _) => currentlyEnabled(Ext_Zve32x), // vstart
    (0x009, _, _) => currentlyEnabled(Ext_Zve32x), // vxsat
    (0x00A, _, _) => currentlyEnabled(Ext_Zve32x), // vxrm
    (0x00F, _, _) => currentlyEnabled(Ext_Zve32x), // vcsr
    (0xC20, _, _) => currentlyEnabled(Ext_Zve32x), // vl
    (0xC21, _, _) => currentlyEnabled(Ext_Zve32x), // vtype
    (0xC22, _, _) => currentlyEnabled(Ext_Zve32x), // vlenb
    (0x321, _, _) => currentlyEnabled(Ext_Smcntrpmf), // mcyclecfg
    (0x721, _, _) => currentlyEnabled(Ext_Smcntrpmf) & xlen == 32, // mcyclecfgh
    (0x322, _, _) => currentlyEnabled(Ext_Smcntrpmf), // minstretcfg
    (0x722, _, _) => currentlyEnabled(Ext_Smcntrpmf) & xlen == 32, // minstretcfgh
    (0x180, priv, _) => satp_accessible(priv),
    (0x015, priv, access_type) =>
      currentlyEnabled(Ext_Zkr) &
      access_type != CSRRead &
      (match priv {
        Machine           => true,
        User              => mseccfg[USEED] == 0b1,
        Supervisor        => mseccfg[SSEED] == 0b1,
        VirtualSupervisor => false,
        VirtualUser       => false,
      }),
    (0b0011001 /* 0x320 */ @ index : bits(5), _, _) if unsigned(index) >= 3 => currentlyEnabled(Ext_Zihpm), // mhpmevent3..31
    (0b1011000 /* 0xB00 */ @ index : bits(5), _, _) if unsigned(index) >= 3 => currentlyEnabled(Ext_Zihpm), // mhpmcounter3..31
    (0b1011100 /* 0xB80 */ @ index : bits(5), _, _) if unsigned(index) >= 3 => currentlyEnabled(Ext_Zihpm) & xlen == 32, // mhpmcounterh3..31
    (0b1100000 /* 0xC00 */ @ index : bits(5), priv, _) if unsigned(index) >= 3 => currentlyEnabled(Ext_Zihpm) & counter_enabled(unsigned(index), priv), // hpmcounter3..31
    (0b1100100 /* 0xC80 */ @ index : bits(5), priv, _) if unsigned(index) >= 3 => currentlyEnabled(Ext_Zihpm) & xlen == 32 & counter_enabled(unsigned(index), priv), // hpmcounterh3..31
    (0b0111001 /* 0x720 */ @ index : bits(5), _, _) if unsigned(index) >= 3 => currentlyEnabled(Ext_Sscofpmf) & (xlen == 32),
    (0xDA0, _, _) => currentlyEnabled(Ext_Sscofpmf) & currentlyEnabled(Ext_S),
    (0x14D, priv, _) => is_stimecmp_accessible(priv),
    (0x15D, priv, _) => is_stimecmp_accessible(priv) & xlen == 32,
    (0x011, p, _) => is_ssp_accessible(p),
    (0x181, p, _) => currentlyEnabled(Ext_Ssqosid) & (p != VirtualSupervisor & p != VirtualUser),
    (0x001, _, _) => currentlyEnabled(Ext_F) | currentlyEnabled(Ext_Zfinx),
    (0x002, _, _) => currentlyEnabled(Ext_F) | currentlyEnabled(Ext_Zfinx),
    (0x003, _, _) => currentlyEnabled(Ext_F) | currentlyEnabled(Ext_Zfinx),
    (0xC00, priv, _) => currentlyEnabled(Ext_Zicntr) & counter_enabled(0, priv), // cycle
    (0xC01, priv, _) => currentlyEnabled(Ext_Zicntr) & counter_enabled(1, priv), // time
    (0xC02, priv, _) => currentlyEnabled(Ext_Zicntr) & counter_enabled(2, priv), // instret
    (0xC80, priv, _) => currentlyEnabled(Ext_Zicntr) & xlen == 32 & counter_enabled(0, priv), // cycleh
    (0xC81, priv, _) => currentlyEnabled(Ext_Zicntr) & xlen == 32 & counter_enabled(1, priv), // timeh
    (0xC82, priv, _) => currentlyEnabled(Ext_Zicntr) & xlen == 32 & counter_enabled(2, priv), // instreth
    (0xB00, _, _) => currentlyEnabled(Ext_Zicntr), // mcycle
    (0xB02, _, _) => currentlyEnabled(Ext_Zicntr), // minstret
    (0xB80, _, _) => currentlyEnabled(Ext_Zicntr) & xlen == 32, // mcycleh
    (0xB82, _, _) => currentlyEnabled(Ext_Zicntr) & xlen == 32, // minstreth
    (0x30C, _, _) => is_mstateen_accessible(),
    (0x30D, _, _) => is_mstateen_accessible(),
    (0x30E, _, _) => is_mstateen_accessible(),
    (0x30F, _, _) => is_mstateen_accessible(),
    (0x31C, _, _) => is_mstateen_accessible() & (xlen == 32),
    (0x31D, _, _) => is_mstateen_accessible() & (xlen == 32),
    (0x31E, _, _) => is_mstateen_accessible() & (xlen == 32),
    (0x31F, _, _) => is_mstateen_accessible() & (xlen == 32),
    (0x60C, _, _) => is_hstateen_accessible(),
    (0x60D, _, _) => is_hstateen_accessible(),
    (0x60E, _, _) => is_hstateen_accessible(),
    (0x60F, _, _) => is_hstateen_accessible(),
    (0x61C, _, _) => (xlen == 32) & is_hstateen_accessible(),
    (0x61D, _, _) => (xlen == 32) & is_hstateen_accessible(),
    (0x61E, _, _) => (xlen == 32) & is_hstateen_accessible(),
    (0x61F, _, _) => (xlen == 32) & is_hstateen_accessible(),
    (0x10C, _, _) => is_sstateen_accessible(),
    (0x10D, _, _) => is_sstateen_accessible(),
    (0x10E, _, _) => is_sstateen_accessible(),
    (0x10F, _, _) => is_sstateen_accessible(),
    (_, _, _) => false,
  }
}

function write_CSR(csr : csreg, value : xlenbits) = {
  match (csr, value) {
    (0x301, value) => { misa = legalize_misa(misa, value); Ok(misa.bits) },
    (0x300, value) if xlen == 64 => { mstatus = legalize_mstatus(mstatus, value); Ok(mstatus.bits) },
    (0x300, value) if xlen == 32 => { mstatus = legalize_mstatus(mstatus, mstatus.bits[63 .. 32] @ value); Ok(mstatus.bits[31 .. 0]) },
    (0x310, value) if xlen == 32 => { mstatus = legalize_mstatus(mstatus, value @ mstatus.bits[31 .. 0]); Ok(mstatus.bits[63 .. 32]) },
    (0x747, value) if xlen == 32 => {
  mseccfg = legalize_mseccfg(mseccfg, mseccfg.bits[63 .. 32] @ value);
  Ok(mseccfg.bits[31 .. 0])
},
    (0x747, value) if xlen == 64 => {
  mseccfg = legalize_mseccfg(mseccfg, value);
  Ok(mseccfg.bits)
},
    (0x757, value) if xlen == 32 => {
  mseccfg = legalize_mseccfg(mseccfg, value @ mseccfg.bits[31 .. 0]);
  Ok(mseccfg.bits[63 .. 32])
},
    (0x30A, value) if xlen == 32 => { menvcfg = legalize_menvcfg(menvcfg, menvcfg.bits[63 .. 32] @ value); Ok(menvcfg.bits[31 .. 0]) },
    (0x30A, value) if xlen == 64 => { menvcfg = legalize_menvcfg(menvcfg, value); Ok(menvcfg.bits) },
    (0x31A, value) if xlen == 32 => { menvcfg = legalize_menvcfg(menvcfg, value @ menvcfg.bits[31 .. 0]); Ok(menvcfg.bits[63 .. 32]) },
    (0x10A, value) => { senvcfg = legalize_senvcfg(senvcfg, zero_extend(value)); Ok(read_senvcfg().bits[xlen - 1 .. 0]) },
    (0x342, value) => { mcause.bits = value; Ok(mcause.bits) },
    (0x343, value) => { mtval = value; Ok(mtval) },
    (0x340, value) => { mscratch = value; Ok(mscratch) },
    (0x106, value) => { scounteren = legalize_scounteren(scounteren, value); Ok(zero_extend(scounteren.bits)) },
    (0x306, value) => { mcounteren = legalize_mcounteren(mcounteren, value); Ok(zero_extend(mcounteren.bits)) },
    (0x320, value) => { mcountinhibit = legalize_mcountinhibit(mcountinhibit, value); Ok(zero_extend(mcountinhibit.bits)) },
    (0x100, value) => { mstatus = legalize_sstatus(mstatus, value); Ok(lower_mstatus(mstatus).bits[xlen - 1 .. 0]) },
    (0x140, value) => { sscratch = value; Ok(sscratch) },
    (0x142, value) => { scause.bits = value; Ok(scause.bits) },
    (0x143, value) => { stval = value; Ok(stval) },
    (0x7a0, value) => { tselect = value; Ok(tselect) },
    (0x304, value) => { mie = legalize_mie(mie, value); Ok(mie.bits) },
    (0x344, value) => { write_mip(value); Ok(read_mip(IncludePlatformInterrupts).bits) },
    (0x302, value) if xlen == 64 => { medeleg = legalize_medeleg(medeleg, value); Ok(medeleg.bits) },
    (0x302, value) if xlen == 32 => { medeleg = legalize_medeleg(medeleg, medeleg.bits[63 .. 32] @ value); Ok(medeleg.bits[31 .. 0]) },
    (0x312, value) if xlen == 32 => { medeleg = legalize_medeleg(medeleg, value @ medeleg.bits[31 .. 0]); Ok(medeleg.bits[63 .. 32]) },
    (0x303, value) => { mideleg = legalize_mideleg(mideleg, value); Ok(mideleg.bits) },
    (0x144, value) => { write_sip(value); Ok(read_sip(IncludePlatformInterrupts).bits) },
    (0x104, value) => { mie = legalize_sie(mie, mideleg, value); Ok(lower_mie(mie, mideleg).bits) },
    (0x105, value) => { Ok(set_stvec(value)) },
    (0x141, value) => { Ok(set_xepc(Supervisor, value)) },
    (0x305, value) => { Ok(set_mtvec(value)) },
    (0x341, value) => { Ok(set_xepc(Machine, value)) },
    (0x3A @ idx : bits(4), value) if idx[0] == 0b0 | xlen == 32 => {
  let idx = unsigned(idx);
  pmpWriteCfgReg(idx, value);
  Ok(pmpReadCfgReg(idx))
},
    (0x3B @ idx : bits(4), value) => { let idx = unsigned(0b00 @ idx); pmpWriteAddrReg(idx, value); Ok(pmpReadAddrReg(idx)) },
    (0x3C @ idx : bits(4), value) => { let idx = unsigned(0b01 @ idx); pmpWriteAddrReg(idx, value); Ok(pmpReadAddrReg(idx)) },
    (0x3D @ idx : bits(4), value) => { let idx = unsigned(0b10 @ idx); pmpWriteAddrReg(idx, value); Ok(pmpReadAddrReg(idx)) },
    (0x3E @ idx : bits(4), value) => { let idx = unsigned(0b11 @ idx); pmpWriteAddrReg(idx, value); Ok(pmpReadAddrReg(idx)) },
    (0x008, value) => { set_vstart(value[15 .. 0]); Ok(vstart) },
    (0x009, value) => { write_vcsr (vcsr[vxrm], value[0 .. 0]); Ok(zero_extend(vcsr[vxsat])) },
    (0x00A, value) => { write_vcsr (value[1 .. 0], vcsr[vxsat]); Ok(zero_extend(vcsr[vxrm])) },
    (0x00F, value) => { write_vcsr (value [2 .. 1], value [0 .. 0]); Ok(zero_extend(vcsr.bits)) },
    (0x321, value) if xlen == 64 => { mcyclecfg = legalize_smcntrpmf(mcyclecfg, value); Ok(mcyclecfg.bits) },
    (0x321, value) if xlen == 32 => { mcyclecfg = legalize_smcntrpmf(mcyclecfg, mcyclecfg.bits[63 .. 32] @ value); Ok(mcyclecfg.bits[xlen - 1 .. 0]) },
    (0x721, value) if xlen == 32 => { mcyclecfg = legalize_smcntrpmf(mcyclecfg, value @ mcyclecfg.bits[31 .. 0]); Ok(mcyclecfg.bits[63 .. 32]) },
    (0x322, value) if xlen == 64 => { minstretcfg = legalize_smcntrpmf(minstretcfg, value); Ok(minstretcfg.bits[xlen - 1 .. 0]) },
    (0x322, value) if xlen == 32 => { minstretcfg = legalize_smcntrpmf(minstretcfg, minstretcfg.bits[63 .. 32] @ value); Ok(minstretcfg.bits[xlen - 1 .. 0]) },
    (0x722, value) if xlen == 32 => { minstretcfg = legalize_smcntrpmf(minstretcfg, value @ minstretcfg.bits[31 .. 0]); Ok(minstretcfg.bits[63 .. 32]) },
    (0x180, value) => { satp = legalize_satp(architecture(Supervisor), satp, value); Ok(satp) },
    (0x015, _value) => Ok(write_seed_csr()),
    (0b0011001 /* 0x320 */ @ index : bits(5), value) if unsigned(index) >= 3 => {
  let index = hpmidx_from_bits(index);
  write_mhpmevent(index, value);
  Ok(read_mhpmevent(index))
},
    (0b1011000 /* 0xB00 */ @ index : bits(5), value) if unsigned(index) >= 3 => {
  let index = hpmidx_from_bits(index);
  write_mhpmcounter(index, value);
  Ok(read_mhpmcounter(index))
},
    (0b1011100 /* 0xB80 */ @ index : bits(5), value) if xlen == 32 & unsigned(index) >= 3 => {
  let index = hpmidx_from_bits(index);
  write_mhpmcounterh(index, value);
  Ok(read_mhpmcounterh(index))
},
    (0b0111001 /* 0x720 */ @ index : bits(5), value) if xlen == 32 & unsigned(index) >= 3 => {
  let index = hpmidx_from_bits(index);
  write_mhpmeventh(index, value);
  Ok(read_mhpmeventh(index))
},
    (0x14D, value) => { stimecmp[(xlen - 1) .. 0] = value; Ok(stimecmp[xlen - 1 .. 0]) },
    (0x15D, value) if xlen == 32 => { stimecmp[63 .. 32] = value; Ok(stimecmp[63 .. 32]) },
    (0x011, value) => {
  ssp = if xlen == 32 then [value with 1..0 = 0b00] else [value with 2..0 = 0b000];
  Ok(ssp)
},
    (0x181, value) => { srmcfg = legalize_srmcfg(srmcfg, value); Ok(srmcfg.bits) },
    (0x001, value) => { write_fcsr(fcsr[FRM], value[4..0]); Ok(zero_extend(fcsr[FFLAGS])) },
    (0x002, value) => { write_fcsr(value[2..0], fcsr[FFLAGS]); Ok(zero_extend(fcsr[FRM])) },
    (0x003, value) => { write_fcsr(value[7..5], value[4..0]); Ok(zero_extend(fcsr.bits)) },
    (0xB00, value) => { mcycle[(xlen - 1) .. 0] = value; Ok(value) },
    (0xB02, value) => { minstret[(xlen - 1) .. 0] = value; minstret_increment = false; Ok(value) },
    (0xB80, value) if xlen == 32 => { mcycle[63 .. 32] = value; Ok(value) },
    (0xB82, value) if xlen == 32 => { minstret[63 .. 32] = value; minstret_increment = false; Ok(value) },
    (0x30C, value) if xlen == 32 => { mstateen0 = legalize_mstateen0(mstateen0, mstateen0.bits[63 .. 32] @ value); Ok(mstateen0.bits[31 .. 0]) },
    (0x30D, value) if xlen == 32 => { mstateen1 = legalize_mstateen1(mstateen1, mstateen1.bits[63 .. 32] @ value); Ok(mstateen1.bits[31 .. 0]) },
    (0x30E, value) if xlen == 32 => { mstateen2 = legalize_mstateen2(mstateen2, mstateen2.bits[63 .. 32] @ value); Ok(mstateen2.bits[31 .. 0]) },
    (0x30F, value) if xlen == 32 => { mstateen3 = legalize_mstateen3(mstateen3, mstateen3.bits[63 .. 32] @ value); Ok(mstateen3.bits[31 .. 0]) },
    (0x30C, value) if xlen == 64 => { mstateen0 = legalize_mstateen0(mstateen0, value); Ok(mstateen0.bits) },
    (0x30D, value) if xlen == 64 => { mstateen1 = legalize_mstateen1(mstateen1, value); Ok(mstateen1.bits) },
    (0x30E, value) if xlen == 64 => { mstateen2 = legalize_mstateen2(mstateen2, value); Ok(mstateen2.bits) },
    (0x30F, value) if xlen == 64 => { mstateen3 = legalize_mstateen3(mstateen3, value); Ok(mstateen3.bits) },
    (0x31C, value) if xlen == 32 => { mstateen0 = legalize_mstateen0(mstateen0, value @ mstateen0.bits[31 .. 0]); Ok(mstateen0.bits[63 .. 32]) },
    (0x31D, value) if xlen == 32 => { mstateen1 = legalize_mstateen1(mstateen1, value @ mstateen1.bits[31 .. 0]); Ok(mstateen1.bits[63 .. 32]) },
    (0x31E, value) if xlen == 32 => { mstateen2 = legalize_mstateen2(mstateen2, value @ mstateen2.bits[31 .. 0]); Ok(mstateen2.bits[63 .. 32]) },
    (0x31F, value) if xlen == 32 => { mstateen3 = legalize_mstateen3(mstateen3, value @ mstateen3.bits[31 .. 0]); Ok(mstateen3.bits[63 .. 32]) },
    (0x60C, value) if xlen == 32 => { hstateen0 = legalize_hstateen0(hstateen0, hstateen0.bits[63 .. 32] @ value); Ok(hstateen0.bits[31 .. 0]) },
    (0x60D, value) if xlen == 32 => { hstateen1 = legalize_hstateen1(hstateen1, hstateen1.bits[63 .. 32] @ value); Ok(hstateen1.bits[31 .. 0]) },
    (0x60E, value) if xlen == 32 => { hstateen2 = legalize_hstateen2(hstateen2, hstateen2.bits[63 .. 32] @ value); Ok(hstateen2.bits[31 .. 0]) },
    (0x60F, value) if xlen == 32 => { hstateen3 = legalize_hstateen3(hstateen3, hstateen3.bits[63 .. 32] @ value); Ok(hstateen3.bits[31 .. 0]) },
    (0x60C, value) if xlen == 64 => { hstateen0 = legalize_hstateen0(hstateen0, value); Ok(hstateen0.bits) },
    (0x60D, value) if xlen == 64 => { hstateen1 = legalize_hstateen1(hstateen1, value); Ok(hstateen1.bits) },
    (0x60E, value) if xlen == 64 => { hstateen2 = legalize_hstateen2(hstateen2, value); Ok(hstateen2.bits) },
    (0x60F, value) if xlen == 64 => { hstateen3 = legalize_hstateen3(hstateen3, value); Ok(hstateen3.bits) },
    (0x61C, value) if xlen == 32 => { hstateen0 = legalize_hstateen0(hstateen0, value @ hstateen0.bits[31 .. 0]); Ok(hstateen0.bits[63 .. 32]) },
    (0x61D, value) if xlen == 32 => { hstateen1 = legalize_hstateen1(hstateen1, value @ hstateen1.bits[31 .. 0]); Ok(hstateen1.bits[63 .. 32]) },
    (0x61E, value) if xlen == 32 => { hstateen2 = legalize_hstateen2(hstateen2, value @ hstateen2.bits[31 .. 0]); Ok(hstateen2.bits[63 .. 32]) },
    (0x61F, value) if xlen == 32 => { hstateen3 = legalize_hstateen3(hstateen3, value @ hstateen3.bits[31 .. 0]); Ok(hstateen3.bits[63 .. 32]) },
    (0x10C, value) => { sstateen0 = legalize_sstateen0(sstateen0, value[31 .. 0]); Ok(zero_extend(sstateen0.bits)) },
    (0x10D, value) => { sstateen1 = legalize_sstateen1(sstateen1, value[31 .. 0]); Ok(zero_extend(sstateen1.bits)) },
    (0x10E, value) => { sstateen2 = legalize_sstateen2(sstateen2, value[31 .. 0]); Ok(zero_extend(sstateen2.bits)) },
    (0x10F, value) => { sstateen3 = legalize_sstateen3(sstateen3, value[31 .. 0]); Ok(zero_extend(sstateen3.bits)) },
    (csr, _) => {
   // This should be impossible because is_CSR_accessible() should have returned false.
   internal_error(__FILE__, __LINE__, "Write to CSR that does not exist: " ^ bits_str(csr));
},
  }
}

// Implements the general HS-qualified rule from the H extension spec.
// If an access fails in VS/VU mode but would succeed in HS mode, raise a
// virtual instruction exception instead of an illegal instruction exception.
// CSRs that deviate from this rule have explicit clauses defined.
function is_CSR_exception_virtual(csr : csreg, priv : Privilege, access_type : CSRAccessType) = {
  match (csr, priv, access_type) {
    (0x008, _, _) => false, // vstart
    (0x009, _, _) => false, // vxsat
    (0x00A, _, _) => false, // vxrm
    (0x00F, _, _) => false, // vcsr
    (0xC20, _, _) => false, // vl
    (0xC21, _, _) => false, // vtype
    (0xC22, _, _) => false, // vlenb
    (0x180, _, _) => true,
    (0x001, _, _) => false,
    (0x002, _, _) => false,
    (0x003, _, _) => false,
    (csr, _, access_type) => check_CSR(csr, Supervisor, access_type),
  }
}

function clause currentlyEnabled(Ext_Smcntrpmf) = hartSupports(Ext_Smcntrpmf) & currentlyEnabled(Ext_Zicntr)

bitfield CountSmcntrpmf : bits(64) = {
  MINH  : 62,
  SINH  : 61,
  UINH  : 60,
  VSINH : 59,
  VUINH : 58,
}

function legalize_smcntrpmf(c : CountSmcntrpmf, value : bits(64)) -> CountSmcntrpmf = {
  let v = Mk_CountSmcntrpmf(value);
  // For each bit in 61:58, if the associated privilege mode is not implemented, the bit is read-only zero.
  [ c with
    MINH  = v[MINH],
    SINH  = if currentlyEnabled(Ext_S) then v[SINH] else 0b0,
    UINH  = if currentlyEnabled(Ext_U) then v[UINH] else 0b0,
    VSINH = if currentlyEnabled(Ext_H) then v[VSINH] else 0b0,
    VUINH = if currentlyEnabled(Ext_H) then v[VUINH] else 0b0,
  ]
}

register mcyclecfg : CountSmcntrpmf
register minstretcfg : CountSmcntrpmf

mapping clause csr_name_map = 0x321  <-> "mcyclecfg"
mapping clause csr_name_map = 0x721  <-> "mcyclecfgh"
mapping clause csr_name_map = 0x322  <-> "minstretcfg"
mapping clause csr_name_map = 0x722  <-> "minstretcfgh"




function counter_priv_filter_bit(reg : CountSmcntrpmf, priv : Privilege) -> bits(1) =
  // When all xINH bits are zero, event counting is enabled in all modes.
  match priv {
    Machine           => reg[MINH],
    Supervisor        => reg[SINH],
    VirtualSupervisor => reg[VSINH],
    User              => reg[UINH],
    VirtualUser       => reg[VUINH],
  }

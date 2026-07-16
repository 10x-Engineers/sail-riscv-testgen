// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================

// Callbacks for state-changing events

/// Called upon successful instruction fetch with the opcode.
/// If there is a fetch error then this is not called (but trap_callback() will be).
val fetch_callback = pure {cpp: "fetch_callback"} : forall 'n, 'n in {16, 32}. (bits('n)) -> unit
function fetch_callback(_) = ()

val mem_write_callback = pure {cpp: "mem_write_callback"} : forall 'n, 0 < 'n <= max_mem_access . (/* access type */ string, /* addr */ physaddrbits, /* width */ int('n), /* value */ bits(8 * 'n)) -> unit
// Named-but-unused parameters, not a single tuple-wildcard `_`: isla-sail
// mis-compiles the synthetic "mark unused tuple fields as used" code Sail
// generates for `_` bound to a >=2-element tuple parameter (the function's
// declared parameter and the variable referenced in that synthetic code end
// up as two different, inconsistently-named identifiers in the Jib IR,
// producing a VariableNotFound at symbolic-execution time). Every default
// callback stub below with >=2 parameters needs this workaround; single-
// parameter callbacks (no tuple to synthesize) are unaffected.
function mem_write_callback(_access_type, _addr, _width, _value) = ()

val mem_read_callback = pure {cpp: "mem_read_callback"} : forall 'n, 0 < 'n <= max_mem_access . (/* access type */ string, /* addr */ physaddrbits, /* width */ int('n), /* value */ bits(8 * 'n)) -> unit
function mem_read_callback(_access_type, _addr, _width, _value) = ()

val mem_exception_callback = pure {cpp: "mem_exception_callback"} : (/* addr */ physaddrbits, /* exception code */ exc_code) -> unit
function mem_exception_callback(_addr, _exc_code) = ()

/// Called at the end of every step when PC is advanced to the next
/// instruction. This includes taken branches. It is not called when
/// the hart is waiting in WFI/WRS. The parameter is the new PC.
val pc_write_callback = pure {cpp: "pc_write_callback"} : (/* new_pc */ xlenbits) -> unit
function pc_write_callback(_) = ()

val xreg_full_write_callback = pure {cpp: "xreg_full_write_callback"} : (string, regidx, xlenbits) -> unit
function xreg_full_write_callback(_name, _reg, _value) = ()

val csr_full_write_callback = pure {cpp: "csr_full_write_callback"} : (string, csreg, xlenbits) -> unit
function csr_full_write_callback(_name, _csr, _value) = ()

val csr_full_read_callback = pure {cpp: "csr_full_read_callback"} : (string, csreg, xlenbits) -> unit
function csr_full_read_callback(_name, _csr, _value) = ()

/// Called when control flow is redirected from just executing the next instruction.
/// This includes:
///
///  * Unconditional jumps (jal, jalr)
///  * Traps
///  * Returning from trap handlers (mret, sret)
///  * Conditional branches that are taken (even if the target is the same instruction that
///    would have been executed if they were not taken).
///
/// The parameter is the new PC. pc_write_callback() will also be called after
/// this with the same parameter.
val redirect_callback = pure {cpp: "redirect_callback"} : (/* new_pc */ xlenbits) -> unit
function redirect_callback(_) = ()

/// Called on interrupts and exceptions. The exc_code does not include the 'interrupt' bit which is
/// in a separate bool.
val trap_callback = pure {cpp: "trap_callback"} : (/* is_interrupt */ bool, /* interrupt/exception cause */ exc_code) -> unit
function trap_callback(_is_interrupt, _exc_code) = ()

/// Called on xrets (mret <=> true, sret <=> false).
val xret_callback = pure {cpp: "xret_callback"} : (/* is_mret */ bool) -> unit
function xret_callback(_) = ()

// Overloads for easier use of callbacks
function csr_name_write_callback(name : string, value : xlenbits) -> unit = {
  let csr = csr_name_map(name);
  csr_full_write_callback(name, csr, value);
}
function csr_id_write_callback(csr : csreg, value : xlenbits) -> unit = {
  let name = csr_name_map(csr);
  csr_full_write_callback(name, csr, value);
}
function csr_name_read_callback(name : string, value : xlenbits) -> unit = {
  let csr = csr_name_map(name);
  csr_full_read_callback(name, csr, value);
}
function csr_id_read_callback(csr : csreg, value : xlenbits) -> unit = {
  let name = csr_name_map(csr);
  csr_full_read_callback(name, csr, value);
}

overload csr_write_callback = {csr_name_write_callback, csr_id_write_callback, csr_full_write_callback}
overload csr_read_callback = {csr_name_read_callback, csr_id_read_callback, csr_full_read_callback}

function long_csr_write_callback(name : string, name_high : string, value : bits(64)) -> unit = {
  csr_write_callback(name, value[xlen - 1 .. 0]);
  if xlen == 32
  then csr_write_callback(name_high, value[63 .. 32]);
}

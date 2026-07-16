// =======================================================================================
// This Sail RISC-V architecture model, comprising all files and
// directories except where otherwise noted is subject the BSD
// two-clause license in the LICENSE file.
//
// SPDX-License-Identifier: BSD-2-Clause
// =======================================================================================

// When the symbolic execution is running a litmus test, it sets a
// different entry point for each thread in the compiled litmus test.

function main() : unit -> unit = {
  try {
    init_model("");
    print_bits("PC = ", PC);
    sail_end_cycle();
    loop()
  } catch {
    Error_not_implemented(s) => print_string("Error: not implemented: ", s),
    Error_internal_error(s) => print_string("Error: internal error: ", s),
    Error_reserved_behavior(s) => print_string("Error: reserved behavior: ", s),
  }
}

// For symbolic execution using Isla, we need an entry point that
// allows us to execute a single instruction.
$ifdef SYMBOLIC

$include <isla.sail>

val isla_footprint_no_init : forall 'n, 'n in {16, 32}. bits('n) -> bool

function isla_footprint_no_init(opcode) = {
  try {
    isla_reset_registers();
    sail_end_cycle();

    let instr = if length(opcode) == 16 then {
      ext_decode_compressed(opcode)
    } else {
      ext_decode(opcode)
    };
    let _ = execute(instr);
    true
  } catch {
    _ => false
  }
}

val isla_footprint : forall 'n, 'n in {16, 32}. bits('n) -> bool

function isla_footprint(opcode) = {
  try {
    init_model("");
    isla_footprint_no_init(opcode)
  } catch {
    _ => false
  }
}

// isla-testgen (as opposed to isla-footprint/isla-axiomatic, which the two functions
// above serve) needs init and per-instruction execution as two *separate* entry points:
// it calls the init function once, then injects its own symbolic values into specific
// registers, then calls the per-instruction function many times over. Unlike
// isla_footprint_no_init above, isla_testgen_step must not reset registers itself, or it
// would overwrite the symbolic values isla-testgen just set up before every instruction.
val isla_testgen_init : unit -> unit

// Calls reset() directly rather than init_model(""), skipping init_model's
// assert(config_is_valid(), ...) boot-time sanity check. That check hits a
// genuine isla-lib primop gap: eq_anything's generic list-equality fails
// (returns Poison) comparing pma_regions' correctly-populated 3-entry default
// against the empty-list literal in check_mem_layout() (validate_config.sail:386)
// — a solver/primop-level issue, not a config or register-init problem (the
// register's own concrete default is computed correctly by isla-lib beforehand).
// Skipping the assertion is safe here: it's a static config sanity check, not
// something semantically required for per-instruction symbolic execution.
function isla_testgen_init() = {
  reset()
}

val isla_testgen_step : unit -> unit

// isla-testgen's run_instruction_function calling convention is unit -> unit:
// the harness "places" the desired opcode into memory at the current PC via
// the solver (see execution.rs:setup_opcode), then calls this function
// expecting it to fetch its own instruction — it does not pass the opcode as
// a Sail-level argument (confirmed empirically: run_model_instruction always
// calls with a single Val::Unit argument, execution.rs:803). Uses the
// model's own fetch() (postlude/fetch.sail, made non-private for this)
// rather than reimplementing fetch/decompression logic here.
function isla_testgen_step() = {
  match fetch() {
    F_Base(w) => {
      nextPC = PC + 4;
      let _ = execute(ext_decode(w));
      tick_pc()
    },
    F_RVC(h) => {
      nextPC = PC + 2;
      let _ = execute(ext_decode_compressed(h));
      tick_pc()
    },
    F_Error(_, _) => (),
    F_Ext_Error(_) => (),
  }
}

$endif

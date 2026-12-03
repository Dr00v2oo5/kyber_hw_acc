#!/usr/bin/env bash
set -euo pipefail

# run_all_tests.sh - Compile and simulate all Kyber RTL testbenches inside WSL/Linux
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p sim

run_tb() {
    local name="$1"
    shift
    echo "=== Running $name ==="
    iverilog -g2005 -I rtl -o "sim/${name}.vvp" "$@"
    vvp "sim/${name}.vvp"
}

run_tb tb_mod_arith     rtl/mod_arith.v tb/tb_mod_arith.v
run_tb tb_ntt_core      rtl/mod_arith.v rtl/twiddle_rom.v rtl/poly_bank.v rtl/ntt_core.v tb/tb_ntt_core.v
run_tb tb_poly_mac      rtl/mod_arith.v rtl/twiddle_rom.v rtl/poly_bank.v rtl/poly_mac.v tb/tb_poly_mac.v
run_tb tb_keccak_f1600  rtl/keccak_f1600.v tb/tb_keccak_f1600.v
run_tb tb_sampler_unit  rtl/keccak_f1600.v rtl/sampler_unit.v rtl/poly_bank.v tb/tb_sampler_unit.v
run_tb tb_codec_unit    rtl/poly_bank.v rtl/codec_unit.v tb/tb_codec_unit.v
run_tb tb_kyber_soc_top \
    rtl/mod_arith.v rtl/twiddle_rom.v rtl/poly_bank.v \
    rtl/ntt_core.v rtl/poly_mac.v rtl/keccak_f1600.v \
    rtl/sampler_unit.v rtl/codec_unit.v rtl/kyber_soc_top.v \
    tb/tb_kyber_soc_top.v

echo ""
echo "ALL 7 TESTBENCHES FINISHED!"

#!/bin/sh
# Optional PC check (Linux, needs verilator, tclsh, python3 + cryptography):
# runs vivado/aead_console.tcl against the RTL instead of the JTAG cable.
set -e
cd "$(dirname "$0")"
S=$PWD; R=$S/../rtl
mkdir -p obj
verilator --cc --exe --build -j 8 -O3 -Wno-fatal -Wno-WIDTH -Wno-UNUSED \
  --top-module aead_axi_lite --Mdir $S/obj/vt \
  $R/aead_axi_lite.v $R/chacha20_poly1305.sv $R/chacha20_block.sv \
  $R/chacha20_quarter_round.sv $R/poly1305_core.sv \
  $S/axi_harness.cpp $S/axi_server.cpp -o axi_server > obj/build.log 2>&1
cp obj/vt/axi_server .
tclsh test_console.tcl

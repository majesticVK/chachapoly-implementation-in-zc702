# =============================================================================
# create_aead_jtag.tcl  -  FPGA-only build, no ARM, no Vitis needed
#
#   200 MHz board clock (D18/C19) -> Clocking Wizard
#        clk_out1 100 MHz -> JTAG-to-AXI Master (talks to Vivado over the JTAG cable)
#        clk_out2  10 MHz -> aead_axi_lite + your ChaCha20-Poly1305 core
#   JTAG-to-AXI --> SmartConnect (crosses 100 -> 10 MHz) --> aead_axi_lite
#   Button SW5 / G19 = reset
#
# Run in the Vivado Tcl Console (path must have NO spaces):
#   cd C:/aead_jtag/vivado
#   source create_aead_jtag.tcl
#
# Output: vivado/aead_jtag.bit and vivado/aead_jtag.ltx
# Then:   source aead_console.tcl ; aead_program ; aead_encrypt "hello"
# =============================================================================

set here [file normalize [file dirname [info script]]]
set rtl  [file normalize $here/../rtl]
set proj aead_jtag_zc702
set pdir $here/$proj

if {[string first " " $here] >= 0} {
    error "This folder path contains a space: $here\nCopy the aead_jtag folder to C:/aead_jtag and run again."
}

# --------------------------------------------------------------- project
create_project $proj $pdir -part xc7z020clg484-1 -force

add_files -norecurse [list \
    $rtl/aead_axi_lite.v \
    $rtl/chacha20_poly1305.sv \
    $rtl/chacha20_block.sv \
    $rtl/chacha20_quarter_round.sv \
    $rtl/poly1305_core.sv ]
add_files -fileset constrs_1 -norecurse $here/aead_jtag.xdc
update_compile_order -fileset sources_1

# ---------------------------------------------------------- block design
create_bd_design aead_jtag_bd

# board pins
create_bd_intf_port -mode Slave -vlnv xilinx.com:interface:diff_clock_rtl:1.0 sys_clk
set_property CONFIG.FREQ_HZ 200000000 [get_bd_intf_ports sys_clk]
create_bd_port -dir I -type rst reset_btn
set_property CONFIG.POLARITY ACTIVE_HIGH [get_bd_ports reset_btn]

# clocks: 100 MHz for the JTAG side, 10 MHz for the AEAD core
create_bd_cell -type ip -vlnv xilinx.com:ip:clk_wiz clk_gen
set_property -dict [list \
    CONFIG.PRIM_SOURCE                 {Differential_clock_capable_pin} \
    CONFIG.PRIM_IN_FREQ                {200.000} \
    CONFIG.CLKOUT1_REQUESTED_OUT_FREQ  {100.000} \
    CONFIG.CLKOUT2_USED                {true} \
    CONFIG.CLKOUT2_REQUESTED_OUT_FREQ  {10.000} \
    CONFIG.NUM_OUT_CLKS                {2} \
    CONFIG.USE_RESET                   {false} \
    CONFIG.USE_LOCKED                  {true} ] [get_bd_cells clk_gen]
connect_bd_intf_net [get_bd_intf_ports sys_clk] [get_bd_intf_pins clk_gen/CLK_IN1_D]

# one reset generator per clock
create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset rst_100
create_bd_cell -type ip -vlnv xilinx.com:ip:proc_sys_reset rst_10
connect_bd_net [get_bd_pins clk_gen/clk_out1] [get_bd_pins rst_100/slowest_sync_clk]
connect_bd_net [get_bd_pins clk_gen/clk_out2] [get_bd_pins rst_10/slowest_sync_clk]
connect_bd_net [get_bd_ports reset_btn] [get_bd_pins rst_100/ext_reset_in] [get_bd_pins rst_10/ext_reset_in]
connect_bd_net [get_bd_pins clk_gen/locked] [get_bd_pins rst_100/dcm_locked] [get_bd_pins rst_10/dcm_locked]

# JTAG-to-AXI master: Vivado's Tcl console drives the AXI bus through it
create_bd_cell -type ip -vlnv xilinx.com:ip:jtag_axi jtag_axi_0
connect_bd_net [get_bd_pins clk_gen/clk_out1] [get_bd_pins jtag_axi_0/aclk]
connect_bd_net [get_bd_pins rst_100/peripheral_aresetn] [get_bd_pins jtag_axi_0/aresetn]

# SmartConnect: protocol conversion + clock crossing
create_bd_cell -type ip -vlnv xilinx.com:ip:smartconnect axi_sc
set_property -dict [list CONFIG.NUM_SI {1} CONFIG.NUM_MI {1} CONFIG.NUM_CLKS {2}] [get_bd_cells axi_sc]
connect_bd_net [get_bd_pins clk_gen/clk_out1] [get_bd_pins axi_sc/aclk]
connect_bd_net [get_bd_pins clk_gen/clk_out2] [get_bd_pins axi_sc/aclk1]
connect_bd_net [get_bd_pins rst_100/interconnect_aresetn] [get_bd_pins axi_sc/aresetn]

# the AEAD core (module reference straight from the RTL)
create_bd_cell -type module -reference aead_axi_lite aead_0
connect_bd_net [get_bd_pins clk_gen/clk_out2] [get_bd_pins aead_0/s_axi_aclk]
connect_bd_net [get_bd_pins rst_10/peripheral_aresetn] [get_bd_pins aead_0/s_axi_aresetn]

connect_bd_intf_net [get_bd_intf_pins jtag_axi_0/M_AXI] [get_bd_intf_pins axi_sc/S00_AXI]
connect_bd_intf_net [get_bd_intf_pins axi_sc/M00_AXI]   [get_bd_intf_pins aead_0/s_axi]

# address 0x43C0_0000 (must match ::aead::base in aead_console.tcl)
assign_bd_address -target_address_space [get_bd_addr_spaces jtag_axi_0/Data] \
    -offset 0x43C00000 -range 64K [get_bd_addr_segs aead_0/s_axi/*] -force

regenerate_bd_layout
validate_bd_design
save_bd_design

# ------------------------------------------------------- wrapper + build
set bd_file [get_files aead_jtag_bd.bd]
generate_target all $bd_file
set wrapper [make_wrapper -files $bd_file -top]
add_files -norecurse $wrapper
set_property top aead_jtag_bd_wrapper [current_fileset]
update_compile_order -fileset sources_1

launch_runs impl_1 -to_step write_bitstream -jobs 8
wait_on_run impl_1

if {[get_property PROGRESS [get_runs impl_1]] ne "100%"} {
    error "Implementation did not finish - open the project and check the Messages tab."
}

set wns [get_property STATS.WNS [get_runs impl_1]]
puts "================================================================"
puts " Timing: WNS = $wns ns   (must be >= 0)"
puts "================================================================"

# copy bitstream + debug probes file next to this script
set rdir [get_property DIRECTORY [get_runs impl_1]]
file copy -force $rdir/aead_jtag_bd_wrapper.bit $here/aead_jtag.bit
if {[file exists $rdir/aead_jtag_bd_wrapper.ltx]} {
    file copy -force $rdir/aead_jtag_bd_wrapper.ltx $here/aead_jtag.ltx
} else {
    open_run impl_1
    write_debug_probes -force $here/aead_jtag.ltx
}
open_run impl_1
report_utilization    -file $here/utilization.txt
report_timing_summary -file $here/timing_summary.txt

puts "Wrote $here/aead_jtag.bit and $here/aead_jtag.ltx"
puts "Next: open Hardware Manager is NOT needed - just run:"
puts "   source $here/aead_console.tcl"
puts "   aead_program"
puts "   aead_encrypt \"your message\""

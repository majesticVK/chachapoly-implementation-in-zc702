# ZC702 pins for the JTAG-to-AXI AEAD build (same pins as the earlier LED self-test)

# 200 MHz differential system clock (SYSCLK_P / SYSCLK_N)
set_property PACKAGE_PIN D18      [get_ports sys_clk_clk_p]
set_property PACKAGE_PIN C19      [get_ports sys_clk_clk_n]
set_property IOSTANDARD  LVDS_25  [get_ports sys_clk_clk_p]
set_property IOSTANDARD  LVDS_25  [get_ports sys_clk_clk_n]

# reset push button (active high)
set_property PACKAGE_PIN G19      [get_ports reset_btn]
set_property IOSTANDARD  LVCMOS25 [get_ports reset_btn]
set_false_path -from [get_ports reset_btn]

set_property BITSTREAM.GENERAL.COMPRESS TRUE [current_design]

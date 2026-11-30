/* PC-simulation stand-in: register accesses become AXI cycles on the Verilator model */
#ifndef XIL_IO_H
#define XIL_IO_H
#include "xil_types.h"
#ifdef __cplusplus
extern "C" {
#endif
void Xil_Out32(u32 addr, u32 value);
u32  Xil_In32(u32 addr);
#ifdef __cplusplus
}
#endif
#endif

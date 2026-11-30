// Line-based register server around the Verilator model of aead_axi_lite.
// stdin:  "W <offset> <value>"  or  "R <offset>"   (decimal or 0x hex)
// stdout: one line per R with the value in decimal.
// Used by test_console.tcl to run vivado/aead_console.tcl against the RTL.
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
extern "C" void Xil_Out32(uint32_t, uint32_t);
extern "C" uint32_t Xil_In32(uint32_t);
int main() {
    char op[4]; char a[32], v[32];
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (scanf("%3s", op) == 1) {
        if (op[0] == 'W') {
            scanf("%31s %31s", a, v);
            Xil_Out32(0x43C00000u + (uint32_t)strtoul(a, 0, 0), (uint32_t)strtoul(v, 0, 0));
        } else if (op[0] == 'R') {
            scanf("%31s", a);
            printf("%u\n", Xil_In32(0x43C00000u + (uint32_t)strtoul(a, 0, 0)));
        } else if (op[0] == 'Q') break;
    }
    return 0;
}

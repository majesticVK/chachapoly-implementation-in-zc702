// Drives the Verilator model of aead_axi_lite with real AXI4-Lite handshakes.
// Xil_Out32 / Xil_In32 are implemented here, so the unmodified C driver
// (sw/aead_drv.c) and console (sw/main.c) run against the actual RTL.
#include "Vaead_axi_lite.h"
#include "verilated.h"
#include <cstdio>
#include <cstdlib>
#include <cstdint>

static Vaead_axi_lite *top;
static uint64_t sim_cycles;

static void tick() {
    top->s_axi_aclk = 1; top->eval();
    top->s_axi_aclk = 0; top->eval();
    if (++sim_cycles > 4000000000ull) { fprintf(stderr, "sim limit\n"); exit(2); }
}

extern "C" void harness_init() {
    top = new Vaead_axi_lite;
    top->s_axi_aclk = 0;
    top->s_axi_aresetn = 0;
    top->s_axi_awvalid = 0; top->s_axi_wvalid = 0; top->s_axi_bready = 0;
    top->s_axi_arvalid = 0; top->s_axi_rready = 0;
    top->s_axi_wstrb = 0xF; top->s_axi_awprot = 0; top->s_axi_arprot = 0;
    top->eval();
    for (int i = 0; i < 10; i++) tick();
    top->s_axi_aresetn = 1;
    for (int i = 0; i < 5; i++) tick();
}

extern "C" void Xil_Out32(uint32_t addr, uint32_t v) {
    uint32_t off = addr - 0x43C00000u;
    top->s_axi_awaddr = off; top->s_axi_wdata = v;
    top->s_axi_awvalid = 1; top->s_axi_wvalid = 1; top->s_axi_bready = 1;
    top->eval();
    bool aw = false, w = false, b = false;
    int guard = 0;
    while (!(aw && w && b)) {            // each handshake completes on the edge
        bool awr = top->s_axi_awready && top->s_axi_awvalid;
        bool wr  = top->s_axi_wready  && top->s_axi_wvalid;
        bool bv  = top->s_axi_bvalid  && top->s_axi_bready;
        tick();
        if (awr) { aw = true; top->s_axi_awvalid = 0; }
        if (wr)  { w = true;  top->s_axi_wvalid = 0; }
        if (bv)  { b = true;  top->s_axi_bready = 0; }
        top->eval();
        if (++guard > 100) { fprintf(stderr, "write timeout @%x\n", off); exit(2); }
    }
    top->s_axi_bready = 0; top->eval();
}

extern "C" uint32_t Xil_In32(uint32_t addr) {
    uint32_t off = addr - 0x43C00000u;
    top->s_axi_araddr = off; top->s_axi_arvalid = 1; top->s_axi_rready = 1;
    top->eval();
    int guard = 0;
    while (true) {
        bool ar = top->s_axi_arready;
        tick();
        if (ar) { top->s_axi_arvalid = 0; top->eval(); break; }
        if (++guard > 100) { fprintf(stderr, "AR timeout\n"); exit(2); }
    }
    guard = 0;
    uint32_t d;
    while (true) {
        bool rv = top->s_axi_rvalid;
        d = top->s_axi_rdata;
        tick();
        if (rv) break;
        if (++guard > 100) { fprintf(stderr, "R timeout\n"); exit(2); }
    }
    top->s_axi_rready = 0; top->eval();
    return d;
}

extern "C" uint64_t harness_cycles() { return sim_cycles; }

// console build: inbyte/outbyte map to stdin/stdout
extern "C" char inbyte() { int c = getchar(); if (c == EOF) { fflush(stdout); exit(0); } return (char)c; }
extern "C" void outbyte(char c) { putchar(c); }

// bring the model out of reset before main() runs
static struct HarnessBoot { HarnessBoot() { harness_init(); } } harness_boot;

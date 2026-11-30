`timescale 1ns/1ps
// =============================================================================
// aead_axi_lite.v
// AXI4-Lite front end for chacha20_poly1305 (the core itself is unchanged).
//
// The Zynq ARM core writes key, nonce, lengths, AAD and message into this
// block, sets START, waits for DONE and reads back ciphertext/plaintext + tag.
//
// Written in plain Verilog-2001 on purpose: a Vivado block-design "module
// reference" must have a Verilog or VHDL top file. The SystemVerilog core is
// instantiated inside, which Vivado allows.
//
// Byte order: byte i of any buffer lives in word i/4, bits [8*(i%4)+7 : 8*(i%4)].
// That is exactly how the little-endian ARM stores a byte array, so software
// can copy bytes straight into 32-bit words.
//
// Register map (offsets from the base address, 32-bit accesses only)
//   0x0000 CTRL      W : bit0 START (pulse), bit1 ENCRYPT (1=enc, 0=dec),
//                        bit2 SOFT_RESET (pulse)        R : bit1 = ENCRYPT
//   0x0004 STATUS    R : bit0 BUSY, bit1 DONE, bit2 AUTH_OK, bit3 TAG_VALID,
//                        bit4 LEN_ERROR, bit5 CORE_BUSY
//   0x0008 AAD_LEN   RW: AAD length in bytes      (0..4096)
//   0x000C DATA_LEN  RW: message length in bytes  (0..4096)
//   0x0010 OUT_COUNT R : 16-byte output blocks written so far
//   0x0014 VERSION   R : 0xCC20_1305
//   0x0018 CYCLES    R : clock cycles taken by the last operation
//   0x0020-0x003C KEY[0..7]      RW (32 bytes)
//   0x0040-0x0048 NONCE[0..2]    RW (12 bytes)
//   0x0050-0x005C EXP_TAG[0..3]  RW (16 bytes, used when decrypting)
//   0x0060-0x006C TAG[0..3]      R  (16 bytes, tag computed by the core)
//   0x1000-0x1FFF AAD buffer     W  (4096 bytes)
//   0x2000-0x2FFF DATA buffer    W  (4096 bytes, plaintext or ciphertext)
//   0x3000-0x3FFF OUT buffer     R  (4096 bytes, result)
// =============================================================================
module aead_axi_lite #(
    parameter integer C_S_AXI_ADDR_WIDTH = 16,
    parameter integer C_S_AXI_DATA_WIDTH = 32
)(
    (* X_INTERFACE_PARAMETER = "ASSOCIATED_BUSIF s_axi, ASSOCIATED_RESET s_axi_aresetn" *)
    input  wire                          s_axi_aclk,
    input  wire                          s_axi_aresetn,
    // write address
    input  wire [C_S_AXI_ADDR_WIDTH-1:0] s_axi_awaddr,
    input  wire [2:0]                    s_axi_awprot,
    input  wire                          s_axi_awvalid,
    output reg                           s_axi_awready,
    // write data
    input  wire [C_S_AXI_DATA_WIDTH-1:0] s_axi_wdata,
    input  wire [3:0]                    s_axi_wstrb,
    input  wire                          s_axi_wvalid,
    output reg                           s_axi_wready,
    // write response
    output wire [1:0]                    s_axi_bresp,
    output reg                           s_axi_bvalid,
    input  wire                          s_axi_bready,
    // read address
    input  wire [C_S_AXI_ADDR_WIDTH-1:0] s_axi_araddr,
    input  wire [2:0]                    s_axi_arprot,
    input  wire                          s_axi_arvalid,
    output reg                           s_axi_arready,
    // read data
    output reg  [C_S_AXI_DATA_WIDTH-1:0] s_axi_rdata,
    output wire [1:0]                    s_axi_rresp,
    output reg                           s_axi_rvalid,
    input  wire                          s_axi_rready
);

    wire clk = s_axi_aclk;

    assign s_axi_bresp = 2'b00;   // always OKAY
    assign s_axi_rresp = 2'b00;

    localparam [31:0] VERSION   = 32'hCC20_1305;
    localparam [31:0] MAX_BYTES = 32'd4096;

    // -------------------------------------------------------------- registers
    reg         soft_rst;                // one-cycle pulse from CTRL bit2
    wire        rst = ~s_axi_aresetn | soft_rst;

    reg         start_req;               // one-cycle pulse from CTRL bit0
    reg         enc_mode;
    reg  [31:0] aad_len, data_len;
    reg  [31:0] key_w   [0:7];
    reg  [31:0] nonce_w [0:2];
    reg  [31:0] etag_w  [0:3];

    // results
    reg         busy_r, done_r, auth_ok_r, tag_seen_r, len_err_r;
    reg  [127:0] tag_r;
    reg  [8:0]  out_cnt;
    reg  [31:0] cycles;

    // ------------------------------------------------------------- memories
    // Input buffer: 512 x 128 bit, split into four 32-bit lanes so each AXI
    // word write touches exactly one lane. Index bit 8 = 0 AAD, 1 DATA.
    reg  [31:0] in_mem0 [0:511];
    reg  [31:0] in_mem1 [0:511];
    reg  [31:0] in_mem2 [0:511];
    reg  [31:0] in_mem3 [0:511];
    reg  [8:0]  fidx;                    // feeder read index
    reg  [127:0] in_rd;                  // registered read data (block RAM style)

    always @(posedge clk)
        in_rd <= {in_mem3[fidx], in_mem2[fidx], in_mem1[fidx], in_mem0[fidx]};

    // Output buffer: 256 x 128 bit, written by the core, read over AXI.
    reg  [127:0] out_mem [0:255];
    reg  [7:0]   out_ridx;
    reg  [127:0] out_rd;

    always @(posedge clk)
        out_rd <= out_mem[out_ridx];


    // --------------------------------------------------------------- the core
    wire [255:0] key_bus   = {key_w[7], key_w[6], key_w[5], key_w[4],
                              key_w[3], key_w[2], key_w[1], key_w[0]};
    wire [95:0]  nonce_bus = {nonce_w[2], nonce_w[1], nonce_w[0]};
    wire [127:0] etag_bus  = {etag_w[3], etag_w[2], etag_w[1], etag_w[0]};

    reg          core_start;
    wire         core_in_valid;
    wire         core_in_is_aad;
    wire [127:0] core_in_data;
    wire [4:0]   core_in_bytes;
    wire         core_in_last;
    wire         core_in_ready, core_out_valid, core_auth_ok;
    wire         core_tag_valid, core_done, core_busy;
    wire [127:0] core_out_data, core_auth_tag;
    wire [4:0]   core_out_bytes;

    chacha20_poly1305 #(.MAX_DATA_BLOCKS(256)) u_aead (
        .clk         (clk),
        .rst         (rst),
        .start       (core_start),
        .encrypt     (enc_mode),
        .key         (key_bus),
        .nonce       (nonce_bus),
        .aad_len     ({32'd0, aad_len}),
        .data_len    ({32'd0, data_len}),
        .in_valid    (core_in_valid),
        .in_is_aad   (core_in_is_aad),
        .in_data     (core_in_data),
        .in_bytes    (core_in_bytes),
        .in_last     (core_in_last),
        .expected_tag(etag_bus),
        .in_ready    (core_in_ready),
        .out_data    (core_out_data),
        .out_bytes   (core_out_bytes),
        .out_valid   (core_out_valid),
        .auth_tag    (core_auth_tag),
        .auth_ok     (core_auth_ok),
        .tag_valid   (core_tag_valid),
        .done        (core_done),
        .busy        (core_busy)
    );

    // Output buffer write port, kept free of reset so it maps to block RAM.
    always @(posedge clk)
        if (core_out_valid && !out_cnt[8] && !rst)
            out_mem[out_cnt[7:0]] <= core_out_data;

    // ---------------------------------------------------------------- feeder
    // Streams the AAD blocks, then the DATA blocks, into the core with the
    // in_valid / in_ready handshake.
    localparam [2:0] F_IDLE = 3'd0, F_FETCH = 3'd1, F_WAIT = 3'd2,
                     F_PRESENT = 3'd3, F_RUN = 3'd4;
    reg  [2:0] fst;
    reg        seg;                      // 0 = AAD, 1 = DATA
    reg  [8:0] bidx;                     // block index inside the segment

    wire [8:0] n_aad  = (aad_len  + 32'd15) >> 4;   // blocks, 0..256
    wire [8:0] n_data = (data_len + 32'd15) >> 4;
    wire [8:0] n_seg  = seg ? n_data : n_aad;
    wire [31:0] seg_len = seg ? data_len : aad_len;
    wire       blk_last = (bidx == n_seg - 9'd1);
    wire [4:0] last_bytes = (seg_len[3:0] == 4'd0) ? 5'd16 : {1'b0, seg_len[3:0]};

    assign core_in_valid  = (fst == F_PRESENT);
    assign core_in_is_aad = ~seg;
    assign core_in_data   = in_rd;
    assign core_in_bytes  = blk_last ? last_bytes : 5'd16;
    assign core_in_last   = blk_last;

    wire len_ok = (aad_len <= MAX_BYTES) && (data_len <= MAX_BYTES);

    always @(posedge clk) begin
        if (rst) begin
            fst        <= F_IDLE;
            seg        <= 1'b0;
            bidx       <= 9'd0;
            fidx       <= 9'd0;
            core_start <= 1'b0;
            busy_r     <= 1'b0;
            done_r     <= 1'b0;
            auth_ok_r  <= 1'b0;
            tag_seen_r <= 1'b0;
            len_err_r  <= 1'b0;
            tag_r      <= 128'd0;
            out_cnt    <= 9'd0;
            cycles     <= 32'd0;
        end else begin
            core_start <= 1'b0;

            if (busy_r)
                cycles <= cycles + 32'd1;

            // count every output block the core produces (stored below)
            if (core_out_valid && !out_cnt[8])
                out_cnt <= out_cnt + 9'd1;

            // capture the tag and the verdict when the core reports them
            if (core_tag_valid) begin
                tag_r      <= core_auth_tag;
                auth_ok_r  <= core_auth_ok;
                tag_seen_r <= 1'b1;
            end

            case (fst)
                F_IDLE: begin
                    if (start_req) begin
                        if (!len_ok) begin
                            len_err_r <= 1'b1;
                            done_r    <= 1'b1;   // finish at once so software never hangs
                        end else begin
                            len_err_r  <= 1'b0;
                            done_r     <= 1'b0;
                            busy_r     <= 1'b1;
                            auth_ok_r  <= 1'b0;
                            tag_seen_r <= 1'b0;
                            out_cnt    <= 9'd0;
                            cycles     <= 32'd0;
                            core_start <= 1'b1;
                            seg        <= (n_aad == 9'd0);
                            bidx       <= 9'd0;
                            fst        <= ((n_aad != 9'd0) || (n_data != 9'd0)) ? F_FETCH : F_RUN;
                        end
                    end
                end

                F_FETCH: begin                 // apply the read address
                    fidx <= {seg, bidx[7:0]};
                    fst  <= F_WAIT;
                end

                F_WAIT: fst <= F_PRESENT;      // in_rd becomes valid on this edge

                F_PRESENT: begin               // in_valid is high in this state
                    if (core_in_ready) begin   // handshake on this edge
                        if (!blk_last) begin
                            bidx <= bidx + 9'd1;
                            fst  <= F_FETCH;
                        end else if (!seg && (n_data != 9'd0)) begin
                            seg  <= 1'b1;
                            bidx <= 9'd0;
                            fst  <= F_FETCH;
                        end else begin
                            fst  <= F_RUN;
                        end
                    end
                end

                F_RUN: begin
                    if (core_done) begin
                        busy_r <= 1'b0;
                        done_r <= 1'b1;
                        fst    <= F_IDLE;
                    end
                end

                default: fst <= F_IDLE;
            endcase
        end
    end

    // ------------------------------------------------------------- AXI write
    // Address and data are accepted together (one outstanding write).
    wire [15:0] waddr = s_axi_awaddr;
    wire        wr_go = s_axi_awvalid && s_axi_wvalid && !s_axi_awready && !s_axi_bvalid;
    wire [8:0]  in_widx = {waddr[13], waddr[11:4]};     // 0x1xxx -> 0..255, 0x2xxx -> 256..511
    wire        in_wsel = (waddr[15:12] == 4'h1) || (waddr[15:12] == 4'h2);

    // input buffer writes (kept free of reset so Vivado maps them to block RAM)
    always @(posedge clk) begin
        if (wr_go && in_wsel) begin
            case (waddr[3:2])
                2'd0: in_mem0[in_widx] <= s_axi_wdata;
                2'd1: in_mem1[in_widx] <= s_axi_wdata;
                2'd2: in_mem2[in_widx] <= s_axi_wdata;
                default: in_mem3[in_widx] <= s_axi_wdata;
            endcase
        end
    end

    integer i;
    always @(posedge clk) begin
        if (!s_axi_aresetn) begin
            s_axi_awready <= 1'b0;
            s_axi_wready  <= 1'b0;
            s_axi_bvalid  <= 1'b0;
            start_req     <= 1'b0;
            soft_rst      <= 1'b0;
            enc_mode      <= 1'b1;
            aad_len       <= 32'd0;
            data_len      <= 32'd0;
            for (i = 0; i < 8; i = i + 1) key_w[i]   <= 32'd0;
            for (i = 0; i < 3; i = i + 1) nonce_w[i] <= 32'd0;
            for (i = 0; i < 4; i = i + 1) etag_w[i]  <= 32'd0;
        end else begin
            s_axi_awready <= 1'b0;
            s_axi_wready  <= 1'b0;
            start_req     <= 1'b0;
            soft_rst      <= 1'b0;

            if (s_axi_bvalid && s_axi_bready)
                s_axi_bvalid <= 1'b0;

            if (wr_go) begin
                s_axi_awready <= 1'b1;
                s_axi_wready  <= 1'b1;
                s_axi_bvalid  <= 1'b1;

                if (waddr[15:12] == 4'h0) begin
                    case (waddr[11:2])
                        10'h000: begin                  // CTRL
                            enc_mode  <= s_axi_wdata[1];
                            start_req <= s_axi_wdata[0];
                            soft_rst  <= s_axi_wdata[2];
                        end
                        10'h002: aad_len  <= s_axi_wdata;
                        10'h003: data_len <= s_axi_wdata;
                        10'h008, 10'h009, 10'h00A, 10'h00B,
                        10'h00C, 10'h00D, 10'h00E, 10'h00F:
                                 key_w[waddr[4:2]] <= s_axi_wdata;
                        10'h010, 10'h011, 10'h012:
                                 nonce_w[waddr[3:2]] <= s_axi_wdata;
                        10'h014, 10'h015, 10'h016, 10'h017:
                                 etag_w[waddr[3:2]] <= s_axi_wdata;
                        default: ;
                    endcase
                end
            end
        end
    end

    // -------------------------------------------------------------- AXI read
    // Fixed 3-cycle read so the output buffer can be a synchronous block RAM.
    reg  [15:0] raddr;
    reg  [1:0]  rst_stage;               // read pipeline stage

    always @(*) out_ridx = raddr[11:4];

    reg [31:0] reg_rd;
    always @(*) begin
        case (raddr[11:2])
            10'h000: reg_rd = {30'd0, enc_mode, 1'b0};
            10'h001: reg_rd = {26'd0, core_busy, len_err_r, tag_seen_r,
                               auth_ok_r, done_r, busy_r};
            10'h002: reg_rd = aad_len;
            10'h003: reg_rd = data_len;
            10'h004: reg_rd = {23'd0, out_cnt};
            10'h005: reg_rd = VERSION;
            10'h006: reg_rd = cycles;
            10'h008, 10'h009, 10'h00A, 10'h00B,
            10'h00C, 10'h00D, 10'h00E, 10'h00F:
                     reg_rd = key_w[raddr[4:2]];
            10'h010, 10'h011, 10'h012:
                     reg_rd = nonce_w[raddr[3:2]];
            10'h014, 10'h015, 10'h016, 10'h017:
                     reg_rd = etag_w[raddr[3:2]];
            10'h018: reg_rd = tag_r[31:0];
            10'h019: reg_rd = tag_r[63:32];
            10'h01A: reg_rd = tag_r[95:64];
            10'h01B: reg_rd = tag_r[127:96];
            default: reg_rd = 32'd0;
        endcase
    end

    reg [31:0] out_word;
    always @(*) begin
        case (raddr[3:2])
            2'd0:    out_word = out_rd[31:0];
            2'd1:    out_word = out_rd[63:32];
            2'd2:    out_word = out_rd[95:64];
            default: out_word = out_rd[127:96];
        endcase
    end

    always @(posedge clk) begin
        if (!s_axi_aresetn) begin
            s_axi_arready <= 1'b0;
            s_axi_rvalid  <= 1'b0;
            s_axi_rdata   <= 32'd0;
            raddr         <= 16'd0;
            rst_stage     <= 2'd0;
        end else begin
            s_axi_arready <= 1'b0;
            case (rst_stage)
                2'd0: if (s_axi_arvalid) begin   // take the address
                          s_axi_arready <= 1'b1;
                          raddr         <= s_axi_araddr;
                          rst_stage     <= 2'd1;
                      end
                2'd1: rst_stage <= 2'd2;          // output RAM reads raddr
                2'd2: begin
                          s_axi_rdata  <= (raddr[15:12] == 4'h3) ? out_word : reg_rd;
                          s_axi_rvalid <= 1'b1;
                          rst_stage    <= 2'd3;
                      end
                default: if (s_axi_rready) begin
                          s_axi_rvalid <= 1'b0;
                          rst_stage    <= 2'd0;
                      end
            endcase
        end
    end

endmodule

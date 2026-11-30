`timescale 1ns/1ps

// Iterative ChaCha20 block function.
// One double-round (column + diagonal) is performed per clock.
// Total: 10 busy cycles after the start pulse.
module chacha20_block (
    input  logic         clk,
    input  logic         rst,
    input  logic         start,
    input  logic [255:0] key,
    input  logic [31:0]  counter,
    input  logic [95:0]  nonce,
    output logic [511:0] block_out,
    output logic         done,
    output logic         busy
);

    localparam logic [31:0] C0 = 32'h61707865; // "expa"
    localparam logic [31:0] C1 = 32'h3320646e; // "nd 3"
    localparam logic [31:0] C2 = 32'h79622d32; // "2-by"
    localparam logic [31:0] C3 = 32'h6b206574; // "te k"

    logic [511:0] initial_state;
    logic [511:0] work_state;
    logic [3:0]   round_ctr;

    logic [31:0] w[0:15];
    logic [31:0] c_a[0:3], c_b[0:3], c_c[0:3], c_d[0:3];
    logic [31:0] d_a[0:3], d_b[0:3], d_c[0:3], d_d[0:3];
    logic [511:0] next_state;
    logic [511:0] final_state;

    genvar i;
    generate
        for (i = 0; i < 16; i = i + 1) begin : UNPACK
            always_comb w[i] = work_state[32*i +: 32];
        end
    endgenerate

    // Column round.
    chacha20_quarter_round qr_c0(w[0], w[4], w[8],  w[12], c_a[0], c_b[0], c_c[0], c_d[0]);
    chacha20_quarter_round qr_c1(w[1], w[5], w[9],  w[13], c_a[1], c_b[1], c_c[1], c_d[1]);
    chacha20_quarter_round qr_c2(w[2], w[6], w[10], w[14], c_a[2], c_b[2], c_c[2], c_d[2]);
    chacha20_quarter_round qr_c3(w[3], w[7], w[11], w[15], c_a[3], c_b[3], c_c[3], c_d[3]);

    // Diagonal round.
    // (0,5,10,15), (1,6,11,12), (2,7,8,13), (3,4,9,14)
    chacha20_quarter_round qr_d0(c_a[0], c_b[1], c_c[2], c_d[3], d_a[0], d_b[0], d_c[0], d_d[0]);
    chacha20_quarter_round qr_d1(c_a[1], c_b[2], c_c[3], c_d[0], d_a[1], d_b[1], d_c[1], d_d[1]);
    chacha20_quarter_round qr_d2(c_a[2], c_b[3], c_c[0], c_d[1], d_a[2], d_b[2], d_c[2], d_d[2]);
    chacha20_quarter_round qr_d3(c_a[3], c_b[0], c_c[1], c_d[2], d_a[3], d_b[3], d_c[3], d_d[3]);

    always_comb begin
        next_state = work_state;

        // QR0 updates words 0,4,8,12; QR1 -> 1,5,9,13; etc.
        next_state[32*0  +: 32] = d_a[0];
        next_state[32*5  +: 32] = d_b[0];
        next_state[32*10 +: 32] = d_c[0];
        next_state[32*15 +: 32] = d_d[0];

        next_state[32*1  +: 32] = d_a[1];
        next_state[32*6  +: 32] = d_b[1];
        next_state[32*11 +: 32] = d_c[1];
        next_state[32*12 +: 32] = d_d[1];

        next_state[32*2  +: 32] = d_a[2];
        next_state[32*7  +: 32] = d_b[2];
        next_state[32*8  +: 32] = d_c[2];
        next_state[32*13 +: 32] = d_d[2];

        next_state[32*3  +: 32] = d_a[3];
        next_state[32*4  +: 32] = d_b[3];
        next_state[32*9  +: 32] = d_c[3];
        next_state[32*14 +: 32] = d_d[3];
    end

    always_comb begin
        final_state = 512'd0;
        for (integer k = 0; k < 16; k = k + 1)
            final_state[32*k +: 32] = initial_state[32*k +: 32] + next_state[32*k +: 32];
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            initial_state <= '0;
            work_state    <= '0;
            block_out     <= '0;
            round_ctr     <= 4'd0;
            done          <= 1'b0;
            busy          <= 1'b0;
        end else begin
            done <= 1'b0;

            if (start && !busy) begin
                initial_state[31:0]   <= C0;
                initial_state[63:32]  <= C1;
                initial_state[95:64]  <= C2;
                initial_state[127:96] <= C3;

                for (integer j = 0; j < 8; j = j + 1)
                    initial_state[128 + 32*j +: 32] <= key[32*j +: 32];

                initial_state[384 +: 32] <= counter;
                initial_state[416 +: 32] <= nonce[31:0];
                initial_state[448 +: 32] <= nonce[63:32];
                initial_state[480 +: 32] <= nonce[95:64];

                work_state[31:0]   <= C0;
                work_state[63:32]  <= C1;
                work_state[95:64]  <= C2;
                work_state[127:96] <= C3;
                for (integer j2 = 0; j2 < 8; j2 = j2 + 1)
                    work_state[128 + 32*j2 +: 32] <= key[32*j2 +: 32];
                work_state[384 +: 32] <= counter;
                work_state[416 +: 32] <= nonce[31:0];
                work_state[448 +: 32] <= nonce[63:32];
                work_state[480 +: 32] <= nonce[95:64];

                round_ctr <= 4'd0;
                busy      <= 1'b1;
            end else if (busy) begin
                work_state <= next_state;
                if (round_ctr == 4'd9) begin
                    block_out <= final_state;
                    done      <= 1'b1;
                    busy      <= 1'b0;
                end else begin
                    round_ctr <= round_ctr + 4'd1;
                end
            end
        end
    end
endmodule

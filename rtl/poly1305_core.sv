`timescale 1ns/1ps

module poly1305_core (
    input  logic         clk,
    input  logic         rst,
    input  logic         start,
    input  logic [255:0] key,
    input  logic [127:0] data_in,
    input  logic [4:0]   data_bytes,
    input  logic         data_valid,
    input  logic         data_last,
    output logic [127:0] tag,
    output logic         tag_valid,
    output logic         busy
);

    localparam logic [129:0] P = 130'h3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFB; // 2^130 - 5

    logic [129:0] r;
    logic [129:0] acc;
    logic [127:0] s;

    logic [129:0] block_value;
    logic [130:0] acc_plus_block;
    logic [260:0] product;
    logic [129:0] acc_next;

    function automatic [127:0] clamp_r(input [127:0] rin);
        reg [127:0] t;
        begin
            t = rin;
            // RFC 8439 2.5: r &= 0x0ffffffc_0ffffffc_0ffffffc_0fffffff
            // (128-bit little-endian value). FIX: the original cleared
            // t[1:0] and kept bits 33:32, 65:64, 97:96.
            t[127:124] = 4'b0;
            t[97:96]   = 2'b0;
            t[95:92]   = 4'b0;
            t[65:64]   = 2'b0;
            t[63:60]   = 4'b0;
            t[33:32]   = 2'b0;
            t[31:28]   = 4'b0;
            clamp_r = t;
        end
    endfunction

    function automatic [129:0] make_block(
        input [127:0] din,
        input [4:0]   nbytes
    );
        reg [129:0] t;
        begin
            t = 130'd0;
            for (integer i = 0; i < 16; i = i + 1)
                if (i < nbytes)
                    t[8*i +: 8] = din[8*i +: 8];

            if (nbytes < 16)
                t[8*nbytes] = 1'b1;
            else
                t[128] = 1'b1;
            make_block = t;
        end
    endfunction

    function automatic [129:0] reduce_mod_p(input [260:0] x);
        reg [263:0] t;
        reg [133:0] folded;
        begin
            t = 264'd0;
            t[260:0] = x;

            for (integer j = 0; j < 3; j = j + 1) begin
                folded = t[129:0] + (t[263:130] * 134'd5);
                t = 264'd0;
                t[133:0] = folded;
            end

            if (t >= {4'b0,P})
                t = t - {4'b0,P};
            if (t >= {4'b0,P})
                t = t - {4'b0,P};

            reduce_mod_p = t[129:0];
        end
    endfunction

    always_comb begin
        block_value    = make_block(data_in, data_bytes);
        acc_plus_block = {1'b0,acc} + {1'b0,block_value};
        product        = acc_plus_block * r;
        acc_next       = reduce_mod_p(product);
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            r         <= '0;
            acc       <= '0;
            s         <= '0;
            tag       <= '0;
            tag_valid <= 1'b0;
            busy      <= 1'b0;
        end else begin
            tag_valid <= 1'b0;

            if (start && !busy) begin
                r    <= {2'b00,clamp_r(key[127:0])};
                s    <= key[255:128];
                acc  <= 130'd0;
                busy <= 1'b1;
            end else if (busy && data_valid) begin
                acc <= acc_next;

                if (data_last) begin
                    tag       <= acc_next[127:0] + s;
                    tag_valid <= 1'b1;
                    busy      <= 1'b0;
                end
            end
        end
    end
endmodule

`timescale 1ns/1ps

module chacha20_quarter_round (
    input  logic [31:0] a_in,
    input  logic [31:0] b_in,
    input  logic [31:0] c_in,
    input  logic [31:0] d_in,
    output logic [31:0] a_out,
    output logic [31:0] b_out,
    output logic [31:0] c_out,
    output logic [31:0] d_out
);

    function automatic [31:0] rotl32(input [31:0] x, input integer n);
        rotl32 = (x << n) | (x >> (32-n));
    endfunction

    always_comb begin
        logic [31:0] a, b, c, d;
        a = a_in;
        b = b_in;
        c = c_in;
        d = d_in;

        a = a + b;
        d = rotl32(d ^ a, 16);
        c = c + d;
        b = rotl32(b ^ c, 12);
        a = a + b;
        d = rotl32(d ^ a, 8);
        c = c + d;
        b = rotl32(b ^ c, 7);

        a_out = a;
        b_out = b;
        c_out = c;
        d_out = d;
    end
endmodule

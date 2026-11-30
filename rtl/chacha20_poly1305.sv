`timescale 1ns/1ps

module chacha20_poly1305 #(
    parameter integer MAX_DATA_BLOCKS = 256
)(
    input  logic         clk,
    input  logic         rst,
    input  logic         start,
    input  logic         encrypt,
    input  logic [255:0] key,
    input  logic [95:0]  nonce,
    input  logic [63:0]  aad_len,
    input  logic [63:0]  data_len,

    input  logic         in_valid,
    input  logic         in_is_aad,
    input  logic [127:0] in_data,
    input  logic [4:0]   in_bytes,
    input  logic         in_last,

    input  logic [127:0] expected_tag,

    output logic         in_ready,
    output logic [127:0] out_data,
    output logic [4:0]   out_bytes,
    output logic         out_valid,
    output logic [127:0] auth_tag,
    output logic         auth_ok,
    output logic         tag_valid,
    output logic         done,
    output logic         busy
);

    typedef enum logic [4:0] {
        ST_IDLE,
        ST_KEY_WAIT,
        ST_READY,
        ST_SEND_AAD,
        ST_WAIT_AAD,
        ST_SEND_AAD_PENDING,
        ST_WAIT_AAD_PENDING,
        ST_START_CHACHA,
        ST_WAIT_CHACHA,
        ST_SEND_DATA_POLY,
        ST_WAIT_DATA_POLY,
        ST_SEND_LENGTH,
        ST_WAIT_LENGTH,
        ST_CHECK_TAG,
        ST_OUTPUT_PLAIN,
        ST_DONE,
        ST_USE_KS
    } state_t;

    state_t state;

    // ChaCha20 block core.
    logic         ch_start, ch_done, ch_busy;
    logic [31:0]  ch_counter;
    logic [511:0] ch_block;

    chacha20_block u_chacha (
        .clk(clk), .rst(rst), .start(ch_start), .key(key),
        .counter(ch_counter), .nonce(nonce), .block_out(ch_block),
        .done(ch_done), .busy(ch_busy)
    );

    // Poly1305 core.
    logic         poly_start, poly_valid, poly_last;
    logic [255:0] poly_key;
    logic [127:0] poly_data;
    logic [4:0]   poly_bytes;
    logic [127:0] poly_tag;
    logic         poly_tag_valid, poly_busy;

    poly1305_core u_poly (
        .clk(clk), .rst(rst), .start(poly_start), .key(poly_key),
        .data_in(poly_data), .data_bytes(poly_bytes),
        .data_valid(poly_valid), .data_last(poly_last),
        .tag(poly_tag), .tag_valid(poly_tag_valid), .busy(poly_busy)
    );

    logic [127:0] pending_aad;
    logic         have_aad_partial;

    logic [127:0] cur_data;
    logic [4:0]   cur_bytes;
    logic         cur_last;
    logic [127:0] cur_cipher;
    logic [127:0] cur_plain;

    logic [127:0] length_block;

    logic [127:0] plain_mem [0:MAX_DATA_BLOCKS-1];
    logic [4:0]   plain_bytes_mem [0:MAX_DATA_BLOCKS-1];
    integer plain_count;
    integer plain_out_index;

    logic [31:0] payload_block_index;
    logic        aad_only_finalize;

    // FIX: one 64-byte ChaCha20 block covers four 16-byte payload blocks.
    // Keep the current keystream block and use the slice payload_block_index[1:0].
    logic [511:0] ks_block;
    logic [127:0] ks_slice;
    logic         plain_overflow;   // decrypt payload larger than plain_mem

    always_comb begin
        case (payload_block_index[1:0])
            2'd0:    ks_slice = ks_block[127:0];
            2'd1:    ks_slice = ks_block[255:128];
            2'd2:    ks_slice = ks_block[383:256];
            default: ks_slice = ks_block[511:384];
        endcase
    end

    function automatic [127:0] pad16(input [127:0] d, input [4:0] nbytes);
        reg [127:0] t;
        begin
            t = 128'd0;
            for (integer i = 0; i < 16; i = i + 1)
                if (i < nbytes)
                    t[8*i +: 8] = d[8*i +: 8];
            pad16 = t;
        end
    endfunction

    function automatic [127:0] xor_valid(
        input [127:0] d,
        input [511:0] ks,
        input [4:0]   nbytes
    );
        reg [127:0] t;
        begin
            t = 128'd0;
            for (integer i = 0; i < 16; i = i + 1)
                if (i < nbytes)
                    t[8*i +: 8] = d[8*i +: 8] ^ ks[8*i +: 8];
            xor_valid = t;
        end
    endfunction

    always_comb begin
        in_ready = (state == ST_READY);
        busy     = (state != ST_IDLE) && (state != ST_DONE);
    end

    always_ff @(posedge clk) begin
        if (rst) begin
            state             <= ST_IDLE;
            ch_start          <= 1'b0;
            ch_counter        <= 32'd0;
            poly_start        <= 1'b0;
            poly_valid        <= 1'b0;
            poly_last         <= 1'b0;
            poly_key          <= 256'd0;
            poly_data         <= 128'd0;
            poly_bytes        <= 5'd16;
            auth_tag          <= 128'd0;
            auth_ok           <= 1'b0;
            tag_valid         <= 1'b0;
            done              <= 1'b0;
            out_valid         <= 1'b0;
            out_data          <= 128'd0;
            out_bytes         <= 5'd0;
            pending_aad       <= 128'd0;
            have_aad_partial  <= 1'b0;
            aad_only_finalize <= 1'b0;
            cur_data          <= 128'd0;
            cur_bytes         <= 5'd0;
            cur_last          <= 1'b0;
            cur_cipher        <= 128'd0;
            cur_plain         <= 128'd0;
            length_block      <= 128'd0;
            plain_count       <= 0;
            plain_out_index   <= 0;
            payload_block_index <= 0;
            ks_block          <= 512'd0;
            plain_overflow    <= 1'b0;
        end else begin
            // Default one-cycle pulses.
            ch_start   <= 1'b0;
            poly_start <= 1'b0;
            poly_valid <= 1'b0;
            poly_last  <= 1'b0;
            out_valid  <= 1'b0;
            tag_valid  <= 1'b0;
            done       <= 1'b0;

            case (state)
                ST_IDLE: begin
                    auth_ok <= 1'b0;
                    if (start) begin
                        ch_counter          <= 32'd0;
                        payload_block_index <= 0;
                        plain_count         <= 0;
                        plain_out_index     <= 0;
                        have_aad_partial    <= 1'b0;
                        aad_only_finalize   <= 1'b0;
                        plain_overflow      <= 1'b0;
                        ch_start            <= 1'b1;
                        state               <= ST_KEY_WAIT;
                    end
                end

                // Generate ChaCha20 block 0. First 256 bits become Poly1305 key.
                ST_KEY_WAIT: begin
                    if (ch_done) begin
                        poly_key <= {ch_block[255:128], ch_block[127:0]};
                        poly_start <= 1'b1;
                        ch_counter <= 32'd1;
                        state <= ST_READY;
                    end
                end

                ST_READY: begin
                    // Empty AAD + empty payload is legal.
                    if ((aad_len == 64'd0) && (data_len == 64'd0)) begin
                        length_block <= {data_len, aad_len};
                        state <= ST_SEND_LENGTH;
                    end else if (in_valid) begin
                        if (in_is_aad) begin
                            if (in_bytes < 16) begin
                                // AEAD pad16(AAD): zero-fill to a full block.
                                pending_aad      <= pad16(in_data, in_bytes);
                                have_aad_partial <= 1'b1;
                                if (data_len == 64'd0 && in_last) begin
                                    aad_only_finalize <= 1'b1;
                                    state <= ST_SEND_AAD_PENDING;
                                end
                            end else begin
                                poly_data  <= in_data;
                                poly_bytes <= 5'd16;
                                poly_last  <= 1'b0;
                                // If there is no payload, this is the final AAD block.
                                if ((data_len == 64'd0) && in_last)
                                    aad_only_finalize <= 1'b1;
                                state <= ST_SEND_AAD;
                            end
                        end else begin
                            cur_data  <= in_data;
                            cur_bytes <= in_bytes;
                            cur_last  <= in_last;
                            if (have_aad_partial) begin
                                have_aad_partial <= 1'b0;
                                state <= ST_SEND_AAD_PENDING;
                            end else begin
                                state <= ST_START_CHACHA;
                            end
                        end
                    end
                end

                ST_SEND_AAD: begin
                    poly_valid <= 1'b1;
                    poly_last  <= 1'b0;
                    state <= ST_WAIT_AAD;
                end

                ST_WAIT_AAD: begin
                    // Poly consumes the block on the edge where poly_valid was high.
                    if (poly_busy) begin
                        if (aad_only_finalize) begin
                            length_block <= {data_len, aad_len};
                            aad_only_finalize <= 1'b0;
                            state <= ST_SEND_LENGTH;
                        end else begin
                            // FIX: the original captured the next block here without
                            // asserting in_ready (duplicate/hang with a valid/ready source).
                            state <= ST_READY;
                        end
                    end
                end

                ST_SEND_AAD_PENDING: begin
                    poly_data  <= pending_aad;
                    poly_bytes <= 5'd16;
                    poly_last  <= 1'b0;
                    poly_valid <= 1'b1;
                    state <= ST_WAIT_AAD_PENDING;
                end

                ST_WAIT_AAD_PENDING: begin
                    if (poly_busy) begin
                        if (aad_only_finalize) begin
                            length_block <= {data_len, aad_len};
                            aad_only_finalize <= 1'b0;
                            state <= ST_SEND_LENGTH;
                        end else begin
                            state <= ST_START_CHACHA;
                        end
                    end
                end

                // FIX: generate a new keystream block only every 4th payload block,
                // with counter = 1 + index/4 (RFC 8439 2.4); otherwise reuse it.
                ST_START_CHACHA: begin
                    if (payload_block_index[1:0] == 2'd0) begin
                        ch_counter <= 32'd1 + (payload_block_index >> 2);
                        ch_start   <= 1'b1;
                        state      <= ST_WAIT_CHACHA;
                    end else begin
                        state      <= ST_USE_KS;
                    end
                end

                ST_WAIT_CHACHA: begin
                    if (ch_done) begin
                        ks_block <= ch_block;
                        state    <= ST_USE_KS;
                    end
                end

                ST_USE_KS: begin
                    cur_plain  <= xor_valid(cur_data, {384'd0, ks_slice}, cur_bytes);
                    cur_cipher <= encrypt ? xor_valid(cur_data, {384'd0, ks_slice}, cur_bytes)
                                          : pad16(cur_data, cur_bytes);

                    if (!encrypt) begin
                        if (plain_count < MAX_DATA_BLOCKS) begin
                            plain_mem[plain_count]       <= xor_valid(cur_data, {384'd0, ks_slice}, cur_bytes);
                            plain_bytes_mem[plain_count] <= cur_bytes;
                            plain_count <= plain_count + 1;
                        end else begin
                            plain_overflow <= 1'b1;   // FIX: never release a truncated plaintext
                        end
                    end

                    if (encrypt) begin
                        out_data  <= xor_valid(cur_data, {384'd0, ks_slice}, cur_bytes);
                        out_bytes <= cur_bytes;
                        out_valid <= 1'b1;
                    end

                    poly_data  <= encrypt ? xor_valid(cur_data, {384'd0, ks_slice}, cur_bytes)
                                          : pad16(cur_data, cur_bytes);
                    poly_bytes <= 5'd16; // AEAD pad16 makes every ciphertext block full.
                    poly_last  <= 1'b0;
                    payload_block_index <= payload_block_index + 1;
                    state <= ST_SEND_DATA_POLY;
                end

                ST_SEND_DATA_POLY: begin
                    poly_valid <= 1'b1;
                    poly_last  <= 1'b0;
                    state <= ST_WAIT_DATA_POLY;
                end

                ST_WAIT_DATA_POLY: begin
                    if (poly_busy) begin
                        if (cur_last) begin
                            length_block <= {data_len, aad_len};
                            state <= ST_SEND_LENGTH;
                        end else begin
                            state <= ST_READY;
                        end
                    end
                end

                // The length block is always the final Poly1305 block in AEAD.
                ST_SEND_LENGTH: begin
                    poly_data  <= length_block;
                    poly_bytes <= 5'd16;
                    poly_last  <= 1'b1;
                    poly_valid <= 1'b1;
                    state <= ST_WAIT_LENGTH;
                end

                ST_WAIT_LENGTH: begin
                    if (poly_tag_valid)
                        state <= ST_CHECK_TAG;
                end

                ST_CHECK_TAG: begin
                    auth_tag  <= poly_tag;
                    tag_valid <= 1'b1;
                    auth_ok   <= encrypt ? 1'b1 : ((poly_tag == expected_tag) && !plain_overflow);
                    if (encrypt) begin
                        done  <= 1'b1;
                        state <= ST_DONE;
                    end else if ((poly_tag == expected_tag) && !plain_overflow) begin
                        plain_out_index <= 0;
                        state <= ST_OUTPUT_PLAIN;
                    end else begin
                        // Authentication failure: plaintext remains buffered and is never released.
                        done  <= 1'b1;
                        state <= ST_DONE;
                    end
                end

                ST_OUTPUT_PLAIN: begin
                    if (plain_out_index < plain_count) begin
                        out_data  <= plain_mem[plain_out_index];
                        out_bytes <= plain_bytes_mem[plain_out_index];
                        out_valid <= 1'b1;
                        plain_out_index <= plain_out_index + 1;
                    end else begin
                        done  <= 1'b1;
                        state <= ST_DONE;
                    end
                end

                ST_DONE: begin
                    if (!start)
                        state <= ST_IDLE;
                end

                default: state <= ST_IDLE;
            endcase
        end
    end
endmodule

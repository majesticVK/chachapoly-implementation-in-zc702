# ChachaPoly Implementation in ZC702

**Run authenticated encryption in FPGA fabric and control it from the Vivado Tcl Console over JTAG.** This project connects a ChaCha20-Poly1305 RTL core to an AXI4-Lite register interface, then uses Vivado's JTAG-to-AXI IP to send data to the board. No Zynq ARM application or Vitis project is required.

```text
Vivado Tcl Console ── JTAG ──► JTAG-to-AXI (100 MHz)
                                      │
                                 SmartConnect
                                      │ AXI4-Lite
                          ChaCha20-Poly1305 (10 MHz)
```

## What it does

- Encrypts and decrypts messages with ChaCha20-Poly1305 in FPGA logic.
- Authenticates optional additional data (AAD) and rejects invalid tags before returning plaintext.
- Exposes the core through a memory-mapped AXI4-Lite interface.
- Builds a ZC702 bitstream from Tcl and provides Tcl commands for programming and using the board.
- Includes an optional Verilator simulation that exercises the same Tcl interface against the RTL.

| | |
|---|---|
| Board | Xilinx ZC702 (`xc7z020clg484-1`) |
| Toolchain | Xilinx Vivado with the ZC702 device support installed |
| Core clock | 10 MHz (JTAG-to-AXI side runs at 100 MHz) |
| Maximum message / AAD | 4096 bytes each |
| Register base address | `0x43C00000` |

## How encryption works

The design implements the RFC 8439 ChaCha20-Poly1305 AEAD construction. ChaCha20 encrypts the payload and Poly1305 authenticates the AAD and ciphertext. The final 128-bit tag lets the receiver detect a modified ciphertext, tag, AAD, key, or nonce.

```mermaid
flowchart LR
    PC["Vivado Tcl Console"] -->|JTAG transactions| JTAG["JTAG-to-AXI Master\n100 MHz"]
    JTAG --> SC["SmartConnect\nclock-domain crossing"]
    SC --> AXI["aead_axi_lite\nAXI4-Lite register wrapper\n10 MHz"]
    AXI --> CORE["chacha20_poly1305\nAEAD controller"]
    CORE --> CH["chacha20_block\n64-byte keystream block"]
    CORE --> POLY["poly1305_core\n128-bit authentication tag"]
    AXI --> BUF["Key / nonce / AAD /\npayload / result buffers"]
    BUF --> CORE
    CORE --> BUF
```

### Encryption data path

```mermaid
flowchart TD
    IN["256-bit key\n96-bit nonce\nAAD + plaintext"] --> B0["ChaCha20 block 0\ncounter = 0"]
    B0 --> OTK["First 256 bits\nPoly1305 one-time key"]
    IN --> B1["ChaCha20 blocks 1, 2, ...\n64-byte keystream blocks"]
    B1 --> XOR["XOR with plaintext\nvalid bytes only"]
    IN --> XOR
    XOR --> CT["Ciphertext"]
    IN --> PAD["AAD, then padded ciphertext\nthen 64-bit AAD length + 64-bit data length"]
    CT --> PAD
    OTK --> MAC["Poly1305"]
    PAD --> MAC
    MAC --> TAG["128-bit authentication tag"]
```

The controller first runs ChaCha20 with counter 0 and passes the first 256 bits of that output to Poly1305 as its one-time key. It then starts the payload stream at counter 1. Each ChaCha20 block is 64 bytes, and this RTL consumes it as four 16-byte payload slices. For every valid payload byte, encryption is a simple XOR:

```text
ciphertext = plaintext XOR ChaCha20_keystream
```

The Poly1305 core receives AAD (zero-padded to a 16-byte boundary when required), followed by ciphertext, then the 16-byte length block. It produces a tag over that sequence. The plaintext itself is never fed to Poly1305 during encryption; authenticating ciphertext is what makes the ciphertext and tag verifiable before decryption releases data.

### What happens during decryption

```mermaid
flowchart LR
    CT["Ciphertext + supplied tag"] --> KS["ChaCha20 counters 1, 2, ..."]
    KS --> XOR["XOR ciphertext with keystream"]
    CT --> MAC["Poly1305 over AAD + ciphertext + lengths"]
    MAC --> CMP{"Computed tag\nmatches supplied tag?"}
    CMP -->|Yes| OUT["Release plaintext"]
    CMP -->|No| REJECT["Reject: no plaintext released"]
    XOR --> HOLD["Hold decrypted blocks\nuntil verification"]
    HOLD --> CMP
```

For decryption, the same ChaCha20 XOR operation recovers candidate plaintext. The controller holds those plaintext blocks internally while Poly1305 recomputes the authentication tag from the received ciphertext. It releases the buffered plaintext only if the calculated tag equals the supplied tag and the internal buffer did not overflow.

### Inside one ChaCha20 block

ChaCha20 starts with a 16-word (512-bit) state made from four fixed constants, the eight 32-bit key words, a 32-bit block counter, and three 32-bit nonce words. `chacha20_block` applies 10 double rounds. Each double round performs four column quarter rounds followed by four diagonal quarter rounds. Finally, it adds the original state word-by-word to the transformed state, producing the 64-byte keystream block.

```mermaid
flowchart LR
    S["Initial 16-word state\nconstants | key | counter | nonce"] --> R["10 double rounds\ncolumn rounds + diagonal rounds"]
    R --> ADD["Add original state\nword by word"]
    ADD --> OUT["512-bit ChaCha20 output"]
```

## Quick start: build and run on hardware

### 1. Put the project in a path without spaces

The Vivado Tcl build script rejects paths containing spaces. For example, copy or extract this repository to `C:\aead_jtag`.

### 2. Build the bitstream

Open Vivado and run these commands in its Tcl Console:

```tcl
cd C:/aead_jtag/vivado
source create_aead_jtag.tcl
```

Implementation can take about 10–20 minutes. The script reports timing and writes `aead_jtag.bit` and `aead_jtag.ltx` into `vivado/`. Check that the reported WNS is nonnegative.

### 3. Connect and encrypt

Connect and power on the ZC702, then run:

```tcl
source C:/aead_jtag/vivado/aead_console.tcl
aead_program
aead_encrypt "Hello from the ZC702"
```

`aead_program` opens Vivado Hardware Manager, programs the FPGA, and locates the JTAG-to-AXI master. Encryption output includes the key, nonce, ciphertext, tag, measured core cycles, a hardware decryption round trip, and a tampered-tag rejection check.

## Tcl console commands

| Command | Description |
|---|---|
| `aead_encrypt "message"` | Encrypt a UTF-8 message and print ciphertext, tag, timing, and checks |
| `aead_decrypt <ciphertext-hex> <tag-hex>` | Verify and decrypt; plaintext is returned only when authentication succeeds |
| `aead_key <64-hex-digits>` / `aead_key random` | Set a 256-bit key |
| `aead_nonce <24-hex-digits>` / `aead_nonce random` | Set a 96-bit nonce |
| `aead_aad "text"` | Set additional authenticated data (not encrypted); use `aead_aad ""` to clear |
| `aead_show` | Display the current key, nonce, and AAD |
| `aead_rfc` | Load the RFC 8439 test-vector key, nonce, and AAD |
| `aead_selftest` | Run the RFC 8439 self-test against the hardware |
| `aead_help` | Show command help |

Commands can be composed in Tcl:

```tcl
aead_key random
aead_nonce random
aead_aad "packet metadata"
set result [aead_encrypt "Attack at dawn"]
aead_decrypt [dict get $result ciphertext] [dict get $result tag]
```

## Run the PC simulation (optional)

On Linux, install Verilator, Tcl, Python 3, and the Python `cryptography` package. From the repository root:

```sh
./sim/run_test.sh
```

The simulation builds the RTL with Verilator, runs `vivado/aead_console.tcl` through a simulated AXI transport, and checks the result against Python's `cryptography` implementation. It does not require Vivado or a board.

## Repository layout

```text
rtl/       ChaCha20-Poly1305 core and AXI4-Lite wrapper
vivado/    ZC702 constraints, Vivado build script, and hardware Tcl console
sim/       Verilator harness, Tcl test, and Python reference implementation
```

## Security notes

This is an educational hardware integration and verification project, not a production key-management system. The console starts with the RFC 8439 test-vector key and nonce so the self-test is repeatable; these defaults are public and must never be used to protect real data. Supply a secret key and a unique nonce for each message under that key. Nonce reuse with ChaCha20-Poly1305 can compromise confidentiality and authentication.

The Tcl `random` helper is intended for demonstrations and is not a cryptographically secure random-number generator. For real applications, generate keys and nonces with a trusted cryptographic random source and provision them securely. Protect keys printed in the console output and stored in shell history or logs.

## License

No license has been specified yet. Unless a license is added, default copyright rules apply and reuse is not automatically granted.

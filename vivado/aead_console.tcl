# =============================================================================
# aead_console.tcl - type messages in the Vivado Tcl Console, the FPGA encrypts
#
#   source C:/aead_jtag/vivado/aead_console.tcl
#   aead_program                       ;# load aead_jtag.bit into the ZC702
#   aead_encrypt "Hello from ShortOrbit"
#
# Other commands:
#   aead_key    <64 hex digits> | random     set the 256-bit key
#   aead_nonce  <24 hex digits> | random     set the 96-bit nonce
#   aead_aad    "text"                       set the AAD (authenticated, not encrypted)
#   aead_decrypt <ciphertext hex> <tag hex>  decrypt + verify in hardware
#   aead_show                                show key, nonce, AAD
#   aead_rfc                                 load the RFC 8439 key/nonce/AAD
#   aead_selftest                            RFC 8439 test vector in hardware
#   aead_help
#
# Every register access is an AXI transaction sent over the JTAG cable to the
# JTAG-to-AXI Master in the FPGA, which writes the aead_axi_lite registers.
# =============================================================================

namespace eval ::aead {
    variable base  0x43C00000
    variable dir   [file normalize [file dirname [info script]]]
    variable axi   ""
    variable mhz   10
    variable key   ""
    variable nonce ""
    variable aad   ""

    # register offsets (rtl/aead_axi_lite.v)
    variable R_CTRL 0x0000 R_STATUS 0x0004 R_AADLEN 0x0008 R_DATALEN 0x000C
    variable R_VER 0x0014 R_CYC 0x0018 R_KEY 0x0020 R_NONCE 0x0040
    variable R_ETAG 0x0050 R_TAG 0x0060 B_AAD 0x1000 B_DATA 0x2000 B_OUT 0x3000
}

# ------------------------------------------------------------- transport
# (a PC test can define ::aead::wr / ::aead::rd before sourcing this file)
if {[info commands ::aead::wr] eq ""} {
    proc ::aead::wr {off val} {
        variable base; variable axi
        set a [format %08X [expr {$base + $off}]]
        set d [format %08X [expr {$val & 0xFFFFFFFF}]]
        create_hw_axi_txn -quiet -force -type write -address $a -data $d -len 1 aead_wr $axi
        run_hw_axi -quiet [get_hw_axi_txns aead_wr]
    }
    proc ::aead::rd {off} {
        variable base; variable axi
        set a [format %08X [expr {$base + $off}]]
        create_hw_axi_txn -quiet -force -type read -address $a -len 1 aead_rd $axi
        run_hw_axi -quiet [get_hw_axi_txns aead_rd]
        return [expr {"0x[get_property DATA [get_hw_axi_txns aead_rd]]" & 0xFFFFFFFF}]
    }
}

# ----------------------------------------------------------- byte helpers
proc ::aead::hex2bytes {hex} {
    set h [string map {" " "" ":" "" "-" "" "\n" "" "\t" ""} [string trim $hex]]
    if {[string match -nocase 0x* $h]} { set h [string range $h 2 end] }
    if {$h eq ""} { return "" }
    if {[string length $h] % 2 || ![string is xdigit $h]} {
        error "not a valid hex string: $hex"
    }
    return [binary decode hex $h]
}
proc ::aead::bytes2hex {b} { return [binary encode hex $b] }
proc ::aead::text2bytes {s} { return [encoding convertto utf-8 $s] }
proc ::aead::printable {b} {
    set out ""
    binary scan $b cu* l
    foreach c $l { append out [expr {$c >= 32 && $c < 127 ? [format %c $c] : "."}] }
    return $out
}
proc ::aead::rand_bytes {n} {
    set b ""
    for {set i 0} {$i < $n} {incr i} { append b [binary format cu [expr {int(rand()*256)}]] }
    return $b
}

# write a byte string into consecutive 32-bit registers (little-endian)
proc ::aead::write_bytes {off b} {
    set n [string length $b]
    set pad [expr {(4 - $n % 4) % 4}]
    append b [string repeat \x00 $pad]
    binary scan $b iu* words
    set i 0
    foreach w $words { wr [expr {$off + 4*$i}] $w; incr i }
}
# read n bytes from consecutive 32-bit registers
proc ::aead::read_bytes {off n} {
    set b ""
    for {set i 0} {$i < $n} {incr i 4} { append b [binary format iu [rd [expr {$off + $i}]]] }
    return [string range $b 0 [expr {$n - 1}]]
}
proc ::aead::wrap {hex {indent 15}} {
    if {$hex eq ""} { return "(empty)" }
    set lines {}
    for {set i 0} {$i < [string length $hex]} {incr i 64} {
        lappend lines [string range $hex $i [expr {$i + 63}]]
    }
    return [join $lines "\n[string repeat " " $indent]"]
}

# one hardware operation; returns dict {ok cycles out tag}
proc ::aead::run {encrypt in {exp_tag ""}} {
    variable key; variable nonce; variable aad
    variable R_CTRL; variable R_STATUS; variable R_AADLEN; variable R_DATALEN
    variable R_CYC; variable R_KEY; variable R_NONCE; variable R_ETAG; variable R_TAG
    variable B_AAD; variable B_DATA; variable B_OUT
    set n [string length $in]
    if {$n > 4096 || [string length $aad] > 4096} { error "message and AAD must each be at most 4096 bytes" }

    write_bytes $R_KEY   $key
    write_bytes $R_NONCE $nonce
    wr $R_AADLEN  [string length $aad]
    wr $R_DATALEN $n
    if {$exp_tag ne ""}           { write_bytes $R_ETAG $exp_tag }
    if {[string length $aad] > 0} { write_bytes $B_AAD $aad }
    if {$n > 0}                   { write_bytes $B_DATA $in }

    wr $R_CTRL [expr {$encrypt ? 3 : 1}]     ;# bit1 = encrypt, bit0 = start
    set st 0
    for {set p 0} {$p < 1000} {incr p} {
        set st [rd $R_STATUS]
        if {$st & 0x2} break
    }
    if {!($st & 0x2)} { wr $R_CTRL 4; error "hardware did not finish (core was reset)" }
    if {$st & 0x10}   { error "length rejected by hardware" }

    set ok  [expr {$encrypt ? 1 : (($st & 0x4) != 0)}]
    set out ""
    if {$ok && $n > 0} { set out [read_bytes $B_OUT $n] }
    return [dict create ok $ok cycles [rd $R_CYC] out $out tag [read_bytes $R_TAG 16]]
}

proc ::aead::need_hw {} {
    variable axi
    if {[info commands create_hw_axi_txn] ne "" && $axi eq ""} {
        error "FPGA not connected yet - run aead_program first"
    }
}

# ================================================================ commands
proc aead_help {} {
    puts {
  aead_program                          program the ZC702 and find the AXI master
  aead_encrypt "message"                encrypt in hardware, print key/nonce/ciphertext/tag
  aead_decrypt <ciphertext hex> <tag>   decrypt + verify in hardware
  aead_key   <64 hex> | random          set the key
  aead_nonce <24 hex> | random          set the nonce
  aead_aad   "text"                     set the AAD ("" for none)
  aead_show                             show current key / nonce / AAD
  aead_rfc                              load RFC 8439 key / nonce / AAD
  aead_selftest                         check the RFC 8439 vector in hardware
  Tip:  set msg "anything" ; aead_encrypt $msg
}
}

proc aead_program {{bit ""} {ltx ""}} {
    set d $::aead::dir
    if {$bit eq ""} { set bit $d/aead_jtag.bit }
    if {$ltx eq ""} { set ltx $d/aead_jtag.ltx }
    foreach f [list $bit $ltx] {
        if {![file exists $f]} { error "missing $f - run create_aead_jtag.tcl first" }
    }
    catch {open_hw_manager}
    if {[catch {current_hw_server}]} { connect_hw_server -allow_non_jtag }
    if {[catch {current_hw_target}]} { open_hw_target }
    set dev [lindex [get_hw_devices xc7z020*] 0]
    if {$dev eq ""} { error "no xc7z020 found on the JTAG chain - is the board on and the cable plugged in?" }
    current_hw_device $dev
    set_property PROGRAM.FILE $bit $dev
    set_property PROBES.FILE  $ltx $dev
    set_property FULL_PROBES.FILE $ltx $dev
    program_hw_devices $dev
    refresh_hw_device $dev
    set axis [get_hw_axis -quiet]
    if {$axis eq ""} { error "programmed, but no JTAG-to-AXI master found (check the .ltx file)" }
    set ::aead::axi [lindex $axis 0]
    reset_hw_axi $::aead::axi
    set v [::aead::rd $::aead::R_VER]
    if {$v != 0xCC201305} { error [format "AEAD block not answering (VERSION = 0x%08X)" $v] }
    puts "\nAEAD hardware ready (VERSION 0xCC201305) via $::aead::axi"
    aead_show
    puts "Type:  aead_encrypt \"your message\"     (aead_help for all commands)"
}

proc aead_key {k} {
    if {$k eq "random"} { set b [::aead::rand_bytes 32] } else { set b [::aead::hex2bytes $k] }
    if {[string length $b] != 32} { error "key must be 32 bytes (64 hex digits) or the word random" }
    set ::aead::key $b
    puts "key   : [::aead::bytes2hex $b]"
}

proc aead_nonce {v} {
    if {$v eq "random"} { set b [::aead::rand_bytes 12] } else { set b [::aead::hex2bytes $v] }
    if {[string length $b] != 12} { error "nonce must be 12 bytes (24 hex digits) or the word random" }
    set ::aead::nonce $b
    puts "nonce : [::aead::bytes2hex $b]"
}

proc aead_aad {text} {
    set ::aead::aad [::aead::text2bytes $text]
    puts "AAD   : \"$text\"  ([string length $::aead::aad] bytes)"
}

proc aead_show {} {
    puts "key   : [::aead::bytes2hex $::aead::key]"
    puts "nonce : [::aead::bytes2hex $::aead::nonce]"
    puts "AAD   : \"[::aead::printable $::aead::aad]\"  ([string length $::aead::aad] bytes)"
}

proc aead_rfc {} {
    set ::aead::key   [::aead::hex2bytes 808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f]
    set ::aead::nonce [::aead::hex2bytes 070000004041424344454647]
    set ::aead::aad   [::aead::hex2bytes 50515253c0c1c2c3c4c5c6c7]
}

proc aead_encrypt {message} {
    ::aead::need_hw
    set pt [::aead::text2bytes $message]
    set n  [string length $pt]
    set r  [::aead::run 1 $pt]
    set ct [dict get $r out]; set tag [dict get $r tag]; set cyc [dict get $r cycles]

    set d [::aead::run 0 $ct $tag]                         ;# decrypt it back
    set bad [binary format a16 $tag]
    set bad [string replace $bad 0 0 [binary format cu [expr {[scan [string index $tag 0] %c] ^ 1}]]]
    set t [::aead::run 0 $ct $bad]                         ;# tampered tag

    set ctx [::aead::bytes2hex $ct]; set tgx [::aead::bytes2hex $tag]
    puts ""
    puts "================== ChaCha20-Poly1305 on the ZC702 FPGA =================="
    puts " Plaintext  : \"$message\"  ($n bytes)"
    puts " Key        : [::aead::bytes2hex $::aead::key]"
    puts " Nonce      : [::aead::bytes2hex $::aead::nonce]"
    puts " AAD        : \"[::aead::printable $::aead::aad]\"  ([string length $::aead::aad] bytes)"
    puts " Ciphertext : [::aead::wrap $ctx]"
    puts " Tag        : $tgx"
    puts " Hardware   : $cyc clock cycles = [format %.1f [expr {$cyc / double($::aead::mhz)}]] us at $::aead::mhz MHz"
    if {[dict get $d ok] && [dict get $d out] eq $pt} {
        puts " Round trip : decrypted in hardware -> \"[::aead::printable [dict get $d out]]\"  (tag OK)"
    } else {
        puts " Round trip : FAILED"
    }
    puts " Tamper test: tag with 1 bit flipped -> [expr {[dict get $t ok] ? {ACCEPTED (unexpected!)} : {REJECTED, no plaintext released}}]"
    puts "========================================================================="
    puts " To decrypt later:  aead_decrypt $ctx $tgx"
    return [dict create ciphertext $ctx tag $tgx]
}

proc aead_decrypt {ct_hex tag_hex} {
    ::aead::need_hw
    set ct  [::aead::hex2bytes $ct_hex]
    set tag [::aead::hex2bytes $tag_hex]
    if {[string length $tag] != 16} { error "tag must be 16 bytes (32 hex digits)" }
    set r [::aead::run 0 $ct $tag]
    puts ""
    puts " Key        : [::aead::bytes2hex $::aead::key]"
    puts " Nonce      : [::aead::bytes2hex $::aead::nonce]"
    puts " Ciphertext : [::aead::wrap [::aead::bytes2hex $ct]]"
    puts " Tag        : [::aead::bytes2hex $tag]"
    if {[dict get $r ok]} {
        set pt [dict get $r out]
        puts " Result     : TAG OK"
        puts " Plaintext  : \"[::aead::printable $pt]\"  ([string length $pt] bytes)"
        return [encoding convertfrom utf-8 $pt]
    }
    puts " Result     : AUTHENTICATION FAILED - wrong key, nonce, AAD, ciphertext or tag."
    puts "              The hardware released no plaintext."
    return ""
}

proc aead_selftest {} {
    ::aead::need_hw
    set k $::aead::key; set nn $::aead::nonce; set a $::aead::aad
    aead_rfc
    set pt  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    set exp_ct  d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116
    set exp_tag 1ae10b594f09e26a7e902ecbd0600691
    set r [::aead::run 1 $pt]
    set e [expr {[::aead::bytes2hex [dict get $r out]] eq $exp_ct && [::aead::bytes2hex [dict get $r tag]] eq $exp_tag}]
    set r [::aead::run 0 [::aead::hex2bytes $exp_ct] [::aead::hex2bytes $exp_tag]]
    set d [expr {[dict get $r ok] && [dict get $r out] eq $pt}]
    set r [::aead::run 0 [::aead::hex2bytes $exp_ct] [::aead::hex2bytes 1ae10b594f09e26a7e902ecbd0600690]]
    set f [expr {![dict get $r ok]}]
    set ::aead::key $k; set ::aead::nonce $nn; set ::aead::aad $a
    puts " RFC 8439 encrypt        : [expr {$e ? "PASS" : "FAIL"}]"
    puts " RFC 8439 decrypt        : [expr {$d ? "PASS" : "FAIL"}]"
    puts " wrong tag rejected      : [expr {$f ? "PASS" : "FAIL"}]"
    puts [expr {$e && $d && $f ? " SELF-TEST PASSED" : " SELF-TEST FAILED"}]
    return [expr {$e && $d && $f}]
}

# start with the RFC 8439 values so the first result can be checked against the RFC
aead_rfc
puts "AEAD console loaded. Run  aead_program  then  aead_encrypt \"your message\"   (aead_help for more)"

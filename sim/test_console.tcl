# Runs vivado/aead_console.tcl against the RTL (sim/axi_server) instead of the JTAG cable.
set here [file dirname [file normalize [info script]]]
set ::srv [open "|$here/axi_server" r+]
fconfigure $::srv -buffering line
namespace eval ::aead {}
proc ::aead::wr {off val} { puts $::srv "W $off $val" }
proc ::aead::rd {off}     { puts $::srv "R $off"; return [gets $::srv] }
source $here/../vivado/aead_console.tcl
set ::aead::axi sim

set fails 0
proc check {name cond} { global fails; puts [format "  %-45s %s" $name [expr {$cond ? "ok" : "FAIL"}]]; if {!$cond} {incr fails} }

puts "\n### aead_selftest"
check "RFC 8439 self-test" [aead_selftest]

puts "\n### aead_encrypt with the RFC defaults and your own message"
aead_aad "hello-aad"
set r [aead_encrypt "Hello from ShortOrbit"]
set ref [exec python3 $here/ref.py [::aead::bytes2hex $::aead::key] [::aead::bytes2hex $::aead::nonce] \
          [::aead::bytes2hex $::aead::aad] [::aead::bytes2hex [::aead::text2bytes "Hello from ShortOrbit"]]]
check "ciphertext+tag match Python cryptography" [expr {"[dict get $r ciphertext] [dict get $r tag]" eq $ref}]

puts "\n### aead_decrypt (good, then one ciphertext bit flipped)"
set p [aead_decrypt [dict get $r ciphertext] [dict get $r tag]]
check "decrypt returns the message" [expr {$p eq "Hello from ShortOrbit"}]
set badct [string replace [dict get $r ciphertext] 0 1 [format %02x [expr {"0x[string range [dict get $r ciphertext] 0 1]" ^ 1}]]]
check "flipped ciphertext rejected" [expr {[aead_decrypt $badct [dict get $r tag]] eq ""}]

puts "\n### random keys/nonces/AAD/messages vs Python"
expr {srand(42)}
foreach len {0 1 15 16 17 63 64 65 200 1000 4096} alen {0 3 16 0 31 64 1 100 0 255 4096} {
    aead_key random; aead_nonce random
    set ::aead::aad [::aead::rand_bytes $alen]
    set msg ""
    for {set i 0} {$i < $len} {incr i} { append msg [format %c [expr {32 + int(rand()*95)}]] }
    set r [aead_encrypt $msg]
    set ah [::aead::bytes2hex $::aead::aad]; if {$ah eq ""} {set ah -}
    set mh [::aead::bytes2hex [::aead::text2bytes $msg]]; if {$mh eq ""} {set mh -}
    set ref [exec python3 $here/ref.py [::aead::bytes2hex $::aead::key] [::aead::bytes2hex $::aead::nonce] $ah $mh]
    set got "[expr {[dict get $r ciphertext] eq "" ? "-" : [dict get $r ciphertext]}] [dict get $r tag]"
    check "msg $len bytes, AAD $alen bytes" [expr {$got eq $ref}]
}

puts "\n### bad input is refused politely"
check "short key refused"   [catch {aead_key 0011}]
check "odd hex refused"     [catch {aead_decrypt abc 00}]
check "4097-byte message refused" [catch {aead_encrypt [string repeat x 4097]}]

puts "\nRESULT: $fails failing"
puts $::srv Q
exit [expr {$fails != 0}]

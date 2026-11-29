package eco

import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:testing"

target_test_entry :: proc(key: byte, protocol: Target_Protocol, text: string, since, until: u64) -> (entry: Target_Entry) {
    entry.key = key
    entry.protocol, entry.since, entry.until = protocol, since, until
    entry.text_len = copy(entry.text[:], text)
    return
}

@(test)
targets_expire_on_the_next_monday :: proc(t: ^testing.T) {
    // 2026-11-25 is a Wednesday, 2026-11-30 a Monday and 2026-12-07 the Monday after.
    wednesday := u64(1795564800) + 15*60*60
    monday := u64(1795996800)
    testing.expect_value(t, next_monday(wednesday), monday)
    testing.expect_value(t, next_monday(monday), monday+TARGET_WEEK)
    testing.expect_value(t, next_monday(monday-1), monday)
    for now in ([?]u64{0, 1, wednesday, monday, monday+12345}) {
        next := next_monday(now)
        testing.expect(t, next > now && next-now <= TARGET_WEEK)
        testing.expect_value(t, (next/(24*60*60)+3) % 7, u64(0))
    }
}

@(test)
targets_round_trip_and_reject_corruption :: proc(t: ^testing.T) {
    entries := [2]Target_Entry{
        target_test_entry(1, .Tcp, "127.0.0.1:3000", 10, 20),
        target_test_entry(2, .Udp, "[::1]:5353", 30, 40),
    }
    data := targets_encode(entries[:])
    decoded, ok := targets_decode(data)
    testing.expect(t, ok)
    testing.expect_value(t, len(decoded), 2)
    testing.expect_value(t, target_text(&decoded[1]), "[::1]:5353")
    testing.expect_value(t, decoded[1].protocol, Target_Protocol.Udp)
    testing.expect_value(t, decoded[0].until, u64(20))
    for i in 0..<len(data) {
        corrupt := make([]byte, len(data), context.temp_allocator)
        copy(corrupt, data)
        corrupt[i] ~= 0x01
        _, accepted := targets_decode(corrupt)
        testing.expectf(t, !accepted, "a flipped byte %d was accepted", i)
    }
}

@(test)
targets_match_key_protocol_and_parsed_address :: proc(t: ^testing.T) {
    entry := target_test_entry(7, .Tcp, "127.0.0.1:3000", 0, 0)
    key, other: [32]byte = 7, 8
    target, _ := target_endpoint("127.0.0.1:3000")
    testing.expect(t, target_matches(&entry, key[:], .Tcp, target))
    testing.expect(t, !target_matches(&entry, other[:], .Tcp, target))
    testing.expect(t, !target_matches(&entry, key[:], .Udp, target))
    for text in ([?]string{"127.0.0.1:3001", "127.0.0.2:3000", "0.0.0.0:3000", "[::1]:3000"}) {
        different, valid := target_endpoint(text)
        testing.expect(t, valid)
        testing.expectf(t, !target_matches(&entry, key[:], .Tcp, different), "%s matched 127.0.0.1:3000", text)
    }
    for text in ([?]string{"", "localhost:3000", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:70000"}) {
        _, valid := target_endpoint(text)
        testing.expectf(t, !valid, "%q parsed as a target", text)
    }
}

@(test)
targets_close_weekly_and_after_idle :: proc(t: ^testing.T) {
    now := u64(1_800_000_000)
    entry := target_test_entry(1, .Tcp, "127.0.0.1:1", now-10, now+100)
    testing.expect(t, target_open(&entry, 0, now))
    // The weekly expiry closes it whatever the use.
    testing.expect(t, !target_open(&entry, now, now+100))
    // Granted 72 hours ago and never used.
    entry.since, entry.until = now-TARGET_IDLE, now+TARGET_WEEK
    testing.expect(t, !target_open(&entry, 0, now))
    // A use keeps it open for another 72 hours.
    testing.expect(t, target_open(&entry, now-TARGET_IDLE+1, now))
    testing.expect(t, !target_open(&entry, now-TARGET_IDLE, now))
}

@(test)
targets_permit_records_use_and_revocation_applies :: proc(t: ^testing.T) {
    random: [8]byte
    random_bytes(random[:])
    directory := os.get_env("TEMP" when ODIN_OS == .Windows else "TMPDIR", context.temp_allocator)
    if directory == "" { directory = "/tmp" }
    clients := fmt.tprintf("%s/eco-targets-test-%s", directory, string(hex.encode(random[:], context.temp_allocator)))
    defer os.remove(targets_path(clients))
    defer os.remove(targets_used_path(clients))
    key: [32]byte = 9
    text := string(hex.encode(key[:], context.temp_allocator))

    testing.expect(t, !targets_permit(clients, key[:], .Tcp, "127.0.0.1:4000"))
    testing.expect_value(t, expose_cli({clients, text, "tcp", "127.0.0.1:4000"}), 0)
    testing.expect(t, targets_permit(clients, key[:], .Tcp, "127.0.0.1:4000"))
    testing.expect(t, !targets_permit(clients, key[:], .Udp, "127.0.0.1:4000"))
    testing.expect(t, !targets_permit(clients, key[:], .Tcp, "127.0.0.1:4001"))
    used, ok := targets_load(targets_used_path(clients))
    testing.expect(t, ok)
    testing.expect_value(t, len(used), 1)

    // Exposing it again renews instead of duplicating, and a revocation closes it.
    testing.expect_value(t, expose_cli({clients, text, "tcp", "127.0.0.1:4000"}), 0)
    permissions, _ := targets_load(targets_path(clients))
    testing.expect_value(t, len(permissions), 1)
    testing.expect_value(t, expose_cli({"revoke", clients, text, "tcp", "127.0.0.1:4000"}), 0)
    testing.expect(t, !targets_permit(clients, key[:], .Tcp, "127.0.0.1:4000"))

    // A malformed permission store opens nothing.
    testing.expect_value(t, expose_cli({clients, text, "tcp", "127.0.0.1:4000"}), 0)
    testing.expect(t, os.write_entire_file(targets_path(clients), transmute([]byte)string("garbage")) == nil)
    testing.expect(t, !targets_permit(clients, key[:], .Tcp, "127.0.0.1:4000"))
}

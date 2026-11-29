package eco

import "base:runtime"
import "core:crypto"
import "core:encoding/hex"
import "core:fmt"
import "core:net"
import "core:os"
import "deps:blake3"

// A tunnel opens only to a target the operator exposed to that peer, for that protocol. The
// operator writes CLIENTS.targets with eco expose; serve never rewrites it and records use in
// CLIENTS.targets-used instead, so noting a use cannot undo a revocation written meanwhile.
// A permission ends at the first of: the next Monday 00:00 UTC, 72 hours without use, manual
// revocation, and a new key for the peer, which matches no entry.
TARGET_MAGIC :: "ECOTARGT"
TARGET_VERSION :: u32(1)
TARGET_HEADER :: 16
TARGET_TEXT_MAX :: 64
TARGET_ENTRY :: 32+1+8+8+1+TARGET_TEXT_MAX+1
TARGET_ENTRIES_MAX :: 4096
TARGET_DIGEST :: 32
TARGET_IDLE :: u64(72*60*60)
// serve writes a use at most this often per permission.
TARGET_USE_STEP :: u64(60*60)
TARGET_WEEK :: u64(7*24*60*60)

Target_Protocol :: enum u8 { Tcp = 1, Udp = 2 }

Target_Entry :: struct {
    key: [32]byte,
    protocol: Target_Protocol,
    // Granted or renewed in CLIENTS.targets; last used in CLIENTS.targets-used. Unix seconds.
    since: u64,
    // The weekly expiry in CLIENTS.targets; 0 in CLIENTS.targets-used.
    until: u64,
    text_len: int,
    text: [TARGET_TEXT_MAX]byte,
}

target_text :: proc(entry: ^Target_Entry) -> string {
    return string(entry.text[:entry.text_len])
}

targets_path :: proc(clients: string) -> string {
    return fmt.tprintf("%s.targets", clients)
}

targets_used_path :: proc(clients: string) -> string {
    return fmt.tprintf("%s.targets-used", clients)
}

// The Monday 00:00 UTC after now; on a Monday, the one a week later. 1970-01-01 was a Thursday.
next_monday :: proc(now: u64) -> u64 {
    days := now / (24*60*60)
    weekday := (days + 3) % 7 // Monday is 0
    return (days + 7 - weekday) * 24*60*60
}

// Targets are compared parsed, so two spellings of one address cannot differ in permission.
target_endpoint :: proc(text: string) -> (endpoint: net.Endpoint, ok: bool) {
    if len(text) == 0 || len(text) > TARGET_TEXT_MAX { return {}, false }
    endpoint, ok = net.parse_endpoint(text)
    return endpoint, ok && endpoint.port > 0 && endpoint.port <= 65535
}

target_matches :: proc(entry: ^Target_Entry, key: []byte, protocol: Target_Protocol, target: net.Endpoint) -> bool {
    if entry.protocol != protocol || crypto.compare_constant_time(entry.key[:], key) != 1 { return false }
    stored, ok := target_endpoint(target_text(entry))
    return ok && same_endpoint(stored, target)
}

// A missing store is empty. The entries live in the temporary allocator.
targets_load :: proc(path: string) -> (entries: []Target_Entry, ok: bool) {
    data, err := os.read_entire_file_from_path(path, context.temp_allocator)
    if err == .Not_Exist { return nil, true }
    if err != nil { return nil, false }
    return targets_decode(data)
}

targets_decode :: proc(data: []byte) -> (entries: []Target_Entry, ok: bool) {
    if len(data) < TARGET_HEADER+TARGET_DIGEST || string(data[:8]) != TARGET_MAGIC ||
       get_u32(data[8:]) != TARGET_VERSION {
        return nil, false
    }
    count := int(get_u32(data[12:]))
    body := TARGET_HEADER+count*TARGET_ENTRY
    if count > TARGET_ENTRIES_MAX || len(data) != body+TARGET_DIGEST { return nil, false }
    digest := blake3.hash(data[:body])
    if crypto.compare_constant_time(digest[:], data[body:]) != 1 { return nil, false }
    entries = make([]Target_Entry, count, context.temp_allocator)
    for &entry, i in entries {
        record := data[TARGET_HEADER+i*TARGET_ENTRY:][:TARGET_ENTRY]
        copy(entry.key[:], record[:32])
        protocol := record[32]
        if protocol != u8(Target_Protocol.Tcp) && protocol != u8(Target_Protocol.Udp) { return nil, false }
        entry.protocol = Target_Protocol(protocol)
        entry.since, entry.until = get_u64(record[33:]), get_u64(record[41:])
        text_len := int(record[49])
        if text_len == 0 || text_len > TARGET_TEXT_MAX || record[50+TARGET_TEXT_MAX] != 0 { return nil, false }
        entry.text_len = copy(entry.text[:], record[50:50+text_len])
        if _, valid := target_endpoint(target_text(&entry)); !valid { return nil, false }
    }
    return entries, true
}

targets_encode :: proc(entries: []Target_Entry) -> []byte {
    body := TARGET_HEADER+len(entries)*TARGET_ENTRY
    data := make([]byte, body+TARGET_DIGEST, context.temp_allocator)
    copy(data, TARGET_MAGIC)
    put_u32(data[8:], TARGET_VERSION)
    put_u32(data[12:], u32(len(entries)))
    for &entry, i in entries {
        record := data[TARGET_HEADER+i*TARGET_ENTRY:][:TARGET_ENTRY]
        copy(record, entry.key[:])
        record[32] = u8(entry.protocol)
        put_u64(record[33:], entry.since)
        put_u64(record[41:], entry.until)
        record[49] = u8(entry.text_len)
        copy(record[50:], target_text(&entry))
    }
    digest := blake3.hash(data[:body])
    copy(data[body:], digest[:])
    return data
}

targets_save :: proc(path: string, entries: []Target_Entry) -> bool {
    if len(entries) > TARGET_ENTRIES_MAX { return false }
    random: [8]byte
    random_bytes(random[:])
    temp := fmt.tprintf("%s.tmp-%s", path, string(hex.encode(random[:], context.temp_allocator)))
    if !create_seed(temp, targets_encode(entries)) { return false }
    if os.rename(temp, path) != nil {
        _ = os.remove(temp)
        return false
    }
    return true
}

// The last use of a permission, or 0. A malformed use store counts as no use, which can only
// shorten the 72-hour window, never extend it.
target_last_use :: proc(used: []Target_Entry, key: []byte, protocol: Target_Protocol, target: net.Endpoint) -> u64 {
    last: u64
    for &entry in used {
        if target_matches(&entry, key, protocol, target) { last = max(last, entry.since) }
    }
    return last
}

target_open :: proc(permission: ^Target_Entry, last_use, now: u64) -> bool {
    return now < permission.until && now-min(now, max(permission.since, last_use)) < TARGET_IDLE
}

// Decides whether the peer may open a tunnel to target and, if so, records the use.
targets_permit :: proc(clients: string, key: []byte, protocol: Target_Protocol, text: string) -> bool {
    runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
    target, valid := target_endpoint(text)
    if !valid || len(key) != 32 { return false }
    permissions, ok := targets_load(targets_path(clients))
    if !ok { return false }
    used_path := targets_used_path(clients)
    used, used_ok := targets_load(used_path)
    if !used_ok { used = nil }
    now := unix_now()
    last := target_last_use(used, key, protocol, target)
    found := false
    for &permission in permissions {
        if target_matches(&permission, key, protocol, target) && target_open(&permission, last, now) {
            found = true
        }
    }
    if !found { return false }
    if now-min(now, last) >= TARGET_USE_STEP { target_record_use(used_path, used, key, protocol, text, now) }
    return true
}

// Keeps one use per permission and drops uses older than the idle window, so the file stays small.
target_record_use :: proc(path: string, used: []Target_Entry, key: []byte, protocol: Target_Protocol,
                          text: string, now: u64) {
    target, _ := target_endpoint(text)
    kept := make([dynamic]Target_Entry, 0, len(used)+1, context.temp_allocator)
    for &entry in used {
        if target_matches(&entry, key, protocol, target) || now-min(now, entry.since) >= TARGET_IDLE { continue }
        append(&kept, entry)
    }
    entry := Target_Entry{protocol = protocol, since = now}
    copy(entry.key[:], key)
    entry.text_len = copy(entry.text[:], text)
    append(&kept, entry)
    if !targets_save(path, kept[:]) { fmt.eprintln("eco: cannot record the tunnel use in", path) }
}

// A peer is a 64-character key or a label in CLIENTS.
target_peer :: proc(clients, text: string, key: []byte) -> bool {
    return decode_key(text, key) || trust_find_label(clients, text, key)
}

target_protocol :: proc(text: string) -> (Target_Protocol, bool) {
    switch text {
    case "tcp": return .Tcp, true
    case "udp": return .Udp, true
    }
    return .Tcp, false
}

TARGET_USAGE :: `usage: eco expose CLIENTS PEER tcp|udp IP:PORT | list CLIENTS |
       revoke CLIENTS PEER tcp|udp IP:PORT | renew CLIENTS [PEER]`

expose_cli :: proc(args: []string) -> int {
    if len(args) == 0 { return error_exit(TARGET_USAGE) }
    now := unix_now()
    switch args[0] {
    case "list":
        if len(args) != 2 { return error_exit(TARGET_USAGE) }
        permissions, ok := targets_load(targets_path(args[1]))
        if !ok { return error_exit("invalid target store", targets_path(args[1])) }
        used, used_ok := targets_load(targets_used_path(args[1]))
        if !used_ok { used = nil }
        for &entry in permissions {
            target, _ := target_endpoint(target_text(&entry))
            last := target_last_use(used, entry.key[:], entry.protocol, target)
            state := "open"
            if now >= entry.until { state = "expired" } else if !target_open(&entry, last, now) { state = "idle" }
            fmt.printfln("%s\t%s\t%s\t%d\t%d\t%s", string(hex.encode(entry.key[:], context.temp_allocator)),
                         "tcp" if entry.protocol == .Tcp else "udp", target_text(&entry), entry.until, last, state)
        }
        return 0
    case "renew":
        if len(args) != 2 && len(args) != 3 { return error_exit(TARGET_USAGE) }
        key: [32]byte
        if len(args) == 3 && !target_peer(args[1], args[2], key[:]) { return error_exit("unknown peer", args[2]) }
        path := targets_path(args[1])
        permissions, ok := targets_load(path)
        if !ok { return error_exit("invalid target store", path) }
        renewed := 0
        for &entry in permissions {
            if len(args) == 3 && entry.key != key { continue }
            entry.since, entry.until = now, next_monday(now)
            renewed += 1
        }
        if !targets_save(path, permissions) { return error_exit("cannot update", path) }
        fmt.printfln("renewed %d until %d", renewed, next_monday(now))
        return 0
    case "revoke":
        if len(args) != 5 { return error_exit(TARGET_USAGE) }
        return expose_change(args[1:], now, false)
    }
    if len(args) != 4 { return error_exit(TARGET_USAGE) }
    return expose_change(args, now, true)
}

// Adds or renews a permission when grant is set, removes it otherwise.
expose_change :: proc(args: []string, now: u64, grant: bool) -> int {
    clients := args[0]
    key: [32]byte
    if !target_peer(clients, args[1], key[:]) { return error_exit("unknown peer; use its key or its label in", clients) }
    protocol, protocol_ok := target_protocol(args[2])
    if !protocol_ok { return error_exit("expected tcp or udp") }
    target, valid := target_endpoint(args[3])
    if !valid { return error_exit("expected a numeric IP:port target") }
    path := targets_path(clients)
    permissions, ok := targets_load(path)
    if !ok { return error_exit("invalid target store", path) }
    kept := make([dynamic]Target_Entry, 0, len(permissions)+1, context.temp_allocator)
    found := false
    for &entry in permissions {
        if target_matches(&entry, key[:], protocol, target) { found = true; continue }
        append(&kept, entry)
    }
    if !grant && !found { return error_exit("no such exposed target") }
    if grant {
        entry := Target_Entry{protocol = protocol, since = now, until = next_monday(now)}
        entry.key = key
        entry.text_len = copy(entry.text[:], args[3])
        append(&kept, entry)
    }
    if !targets_save(path, kept[:]) { return error_exit("cannot update", path) }
    if grant { fmt.printfln("exposed %s %s until %d", args[2], args[3], next_monday(now)) }
    return 0
}

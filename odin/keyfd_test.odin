package eco

import "core:crypto"
import "core:fmt"
import "core:os"
import "core:testing"

// E11: a key from an inherited pipe, read once; anything else is refused.
@(test)
key_descriptor_reads_a_pipe_once :: proc(t: ^testing.T) {
    defer { crypto.zero_explicit(&inherited_seed, len(inherited_seed)); inherited_seed_loaded = false }
    r, w, err := os.pipe()
    if !testing.expect(t, err == nil) { return }
    seed: [32]byte
    for &b, i in seed { b = u8(i * 7 + 1) }
    _, write_err := os.write(w, seed[:])
    testing.expect(t, write_err == nil)
    os.close(w)
    text := fmt.tprintf("fd:%d", os.fd(r))
    got: [32]byte
    testing.expect(t, read_private_seed(text, got[:]))
    testing.expect(t, got == seed)
    // The pipe is closed now; the seed comes from memory.
    again: [32]byte
    testing.expect(t, read_private_seed(text, again[:]))
    testing.expect(t, again == seed)

    // Refused: garbage, a regular file, a pipe with more than the seed (one test: shared state).
    crypto.zero_explicit(&inherited_seed, len(inherited_seed))
    inherited_seed_loaded = false
    for bad in ([?]string{"fd:", "fd:x", "fd:-1", "fd:0", "fd:99999999999999999999"}) {
        testing.expect(t, !read_private_seed(bad, got[:]))
    }
    temp := os.get_env("TEMP" when ODIN_OS == .Windows else "TMPDIR", context.temp_allocator)
    path := fmt.tprintf("%s/eco-keyfd-%d", temp if temp != "" else "/tmp", os.get_pid())
    f, open_err := os.open(path, {.Read, .Write, .Create, .Trunc})
    if !testing.expect(t, open_err == nil) { return }
    defer { os.close(f); _ = os.remove(path) }
    file_seed: [32]byte = 9
    _, _ = os.write(f, file_seed[:])
    _, _ = os.seek(f, 0, .Start)
    testing.expect(t, !read_private_seed(fmt.tprintf("fd:%d", os.fd(f)), got[:]))
    // A pipe with more than the seed is refused too.
    r2, w2, pipe_err := os.pipe()
    if !testing.expect(t, pipe_err == nil) { return }
    long: [33]byte
    _, _ = os.write(w2, long[:])
    os.close(w2)
    testing.expect(t, !read_private_seed(fmt.tprintf("fd:%d", os.fd(r2)), got[:]))
}

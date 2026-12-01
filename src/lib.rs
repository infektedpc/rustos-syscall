//! `rustos-syscall` — the RustOS syscall ABI.
//!
//! The single source of truth for the syscall interface, shared by
//! the kernel (`rustos-kernel/src/syscall.rs`, which dispatches on
//! these numbers), userspace (`rustos-libc`, which traps on them),
//! and the process model (`rustos-process/src/syscall.rs`, which
//! re-exports them). Before Batch 12 the numbers lived in two
//! places — `rustos-process` and `rustos-libc` — verified identical
//! by hand; a drift would silently break every userspace program.
//! Now there is one definition, and the other crates re-export it.
//!
//! ## Numbers
//!
//! The low numbers are Linux's (`read` 0, `write` 1, `open` 2,
//! `close` 3, `yield` 24, `getpid` 39, `spawn` 57 — the `fork`
//! slot, RustOS has no `fork` yet — `exit` 60, `wait` 61).
//! RustOS-private syscalls live at 1000 and up: `uptime` 1000
//! (Batch 9), and the IPC calls 1001–1003 (Batch 12).
//!
//! ## The dispatch table
//!
//! The kernel dispatches through a static table, not a `match`:
//! one row per syscall — `(number, name, handler)` — sorted by
//! number, looked up with [`lookup`] (binary search). A new
//! syscall slots in by adding one row and one handler function;
//! the table shape, the lookup, and the sortedness pin live here
//! so the kernel cannot drift from them. [`SyscallHandler`] is
//! generic over the devices type so the kernel's table can use
//! its own `SyscallDevices` trait object while the shape stays
//! in this crate.
//!
//! ## Errors
//!
//! The kernel returns a *negative* errno in `rax` on error
//! (Linux convention); [`Error`] is not defined here —
//! `rustos-libc` owns the typed error — but the raw negative
//! values are, so the kernel and the tests agree on them.
//!
//! ## Register convention
//!
//! `rax` = number, `rdi` = a0, `rsi` = a1, `rdx` = a2, result in
//! `rax`. Both entry paths (`int 0x80` and the `syscall`
//! instruction) use it, and both call the same dispatcher, so a
//! program behaves identically whichever trap it issues.

#![cfg_attr(not(test), no_std)]

/// read(fd, buf, len) -> bytes read, or negative errno.
pub const SYS_READ: u64 = 0;
/// write(fd, buf, len) -> bytes written, or negative errno.
pub const SYS_WRITE: u64 = 1;
/// open(path, flags) -> fd, or negative errno.
pub const SYS_OPEN: u64 = 2;
/// close(fd) -> 0, or negative errno.
pub const SYS_CLOSE: u64 = 3;
/// yield() -> 0. Voluntarily give up the CPU.
pub const SYS_YIELD: u64 = 24;
/// getpid() -> pid.
pub const SYS_GETPID: u64 = 39;
/// spawn(path, ...) -> new pid, or negative errno.
pub const SYS_SPAWN: u64 = 57;
/// exit(code) -> never returns.
pub const SYS_EXIT: u64 = 60;
/// wait(pid) -> exit code, or negative errno; blocks if not exited.
pub const SYS_WAIT: u64 = 61;

/// uptime() -> milliseconds since boot. RustOS-private number:
/// the low numbers are Linux's, and Linux has no uptime syscall
/// (`sysinfo` is 99 and returns a struct), so the RustOS-private
/// range starts at 1000 and uptime takes the first slot.
/// Added in Batch 9 for the userspace shell's `uptime` builtin.
pub const SYS_UPTIME: u64 = 1000;

/// msg_send(dst_pid, buf, len) -> bytes sent, or negative errno.
/// Send a message to another task's mailbox (see `rustos-ipc`).
/// RustOS-private, Batch 12.
pub const SYS_MSG_SEND: u64 = 1001;
/// msg_recv(buf, len) -> bytes received, or negative errno.
/// Block until a message arrives in this task's mailbox, then
/// copy it out. RustOS-private, Batch 12.
pub const SYS_MSG_RECV: u64 = 1002;
/// msg_try_recv(buf, len) -> bytes received, or negative errno.
/// Like `msg_recv`, but returns `-EAGAIN` at once when the
/// mailbox is empty instead of blocking. RustOS-private, Batch 12.
pub const SYS_MSG_TRY_RECV: u64 = 1003;

/// Standard file descriptors.
pub const FD_STDIN: u64 = 0;
/// Standard file descriptors.
pub const FD_STDOUT: u64 = 1;
/// Standard file descriptors.
pub const FD_STDERR: u64 = 2;

/// ESRCH: no such process (a `msg_send` to an unknown or dead pid).
pub const ERR_SRCH: i64 = -3;
/// EBADF: bad file descriptor.
pub const ERR_BADF: i64 = -9;
/// EAGAIN: try again (would block — empty mailbox, full mailbox).
pub const ERR_AGAIN: i64 = -11;
/// ENOMEM: out of memory (a `spawn` whose program could not be
/// mapped, or whose frame allocation failed). Added in Batch 13:
/// `spawn` is the first syscall that can run the machine out of
/// memory, so it is the first that needs the number.
pub const ERR_NOMEM: i64 = -12;
/// EFAULT: bad address (null or unmapped buffer).
pub const ERR_FAULT: i64 = -14;
/// EINVAL: invalid argument (oversize buffer, message too long,
/// receive buffer smaller than the queued message).
pub const ERR_INVAL: i64 = -22;
/// ENOSYS: unknown syscall, or a defined syscall the kernel does
/// not implement yet (never fake success).
pub const ERR_NOSYS: i64 = -38;

/// Human-readable name for a syscall number, or "unknown".
pub fn syscall_name(n: u64) -> &'static str {
    match n {
        SYS_READ => "read",
        SYS_WRITE => "write",
        SYS_OPEN => "open",
        SYS_CLOSE => "close",
        SYS_YIELD => "yield",
        SYS_GETPID => "getpid",
        SYS_SPAWN => "spawn",
        SYS_EXIT => "exit",
        SYS_WAIT => "wait",
        SYS_UPTIME => "uptime",
        SYS_MSG_SEND => "msg_send",
        SYS_MSG_RECV => "msg_recv",
        SYS_MSG_TRY_RECV => "msg_try_recv",
        _ => "unknown",
    }
}

/// All defined syscalls, in number order.
pub const ALL_SYSCALLS: &[(u64, &str)] = &[
    (SYS_READ, "read"),
    (SYS_WRITE, "write"),
    (SYS_OPEN, "open"),
    (SYS_CLOSE, "close"),
    (SYS_YIELD, "yield"),
    (SYS_GETPID, "getpid"),
    (SYS_SPAWN, "spawn"),
    (SYS_EXIT, "exit"),
    (SYS_WAIT, "wait"),
    (SYS_UPTIME, "uptime"),
    (SYS_MSG_SEND, "msg_send"),
    (SYS_MSG_RECV, "msg_recv"),
    (SYS_MSG_TRY_RECV, "msg_try_recv"),
];

/// What a syscall did. `Returned` carries the value that goes in
/// the caller's `rax`; `Exited` means the calling task is finished
/// and must never be returned to; `Blocked` means the caller must
/// sleep until the waited-on event happens (the model dispatch in
/// `rustos-process` returns it for `wait` on a live child; the
/// real kernel blocks inside the handler instead — see
/// `rustos-kernel/src/syscall.rs` — and never surfaces it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallOutcome {
    Returned(i64),
    Exited(i32),
    Blocked,
}

/// One handler in the dispatch table: the syscall's register
/// arguments (`a0`, `a1`, `a2`) plus the devices it acts through.
/// Generic over the devices type `D` so the kernel's table can
/// use its own `SyscallDevices` trait object while the table
/// shape lives here.
pub type SyscallHandler<D> = fn(u64, u64, u64, &mut D) -> SyscallOutcome;

/// Look a syscall number up in a dispatch table: a static slice
/// of `(number, name, handler)` rows, sorted by number. Binary
/// search — O(log n) over a table that will only grow as the ABI
/// does. Returns the handler, or `None` for an unknown number
/// (the dispatcher answers `-ENOSYS`). The table must be sorted;
/// the kernel's tests pin that for its own table.
///
/// Generic over the handler type `H` (it only needs to be
/// `Copy`): the kernel's table holds higher-ranked handlers over
/// a `dyn SyscallDevices` trait object, while the process model
/// and this crate's own test hold plain `SyscallHandler<D>` fns —
/// one lookup serves both shapes.
pub fn lookup<H: Copy>(table: &[(u64, &'static str, H)], number: u64) -> Option<H> {
    table
        .binary_search_by_key(&number, |(n, _, _)| *n)
        .ok()
        .map(|i| table[i].2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn returns_42(_a0: u64, _a1: u64, _a2: u64, _d: &mut ()) -> SyscallOutcome {
        SyscallOutcome::Returned(42)
    }

    #[test]
    fn numbers_are_pinned() {
        // The values the kernel, libc, and the process model all
        // agree on. If any of these change, every userspace program
        // breaks silently — pin them here, at the single source of
        // truth.
        assert_eq!(SYS_READ, 0);
        assert_eq!(SYS_WRITE, 1);
        assert_eq!(SYS_OPEN, 2);
        assert_eq!(SYS_CLOSE, 3);
        assert_eq!(SYS_YIELD, 24);
        assert_eq!(SYS_GETPID, 39);
        assert_eq!(SYS_SPAWN, 57);
        assert_eq!(SYS_EXIT, 60);
        assert_eq!(SYS_WAIT, 61);
        // RustOS-private range: uptime first (1000), then IPC.
        assert_eq!(SYS_UPTIME, 1000);
        assert_eq!(SYS_MSG_SEND, 1001);
        assert_eq!(SYS_MSG_RECV, 1002);
        assert_eq!(SYS_MSG_TRY_RECV, 1003);
        assert_eq!(FD_STDIN, 0);
        assert_eq!(FD_STDOUT, 1);
        assert_eq!(FD_STDERR, 2);
        // Errnos are the negative values the kernel returns.
        assert_eq!(ERR_SRCH, -3);
        assert_eq!(ERR_BADF, -9);
        assert_eq!(ERR_AGAIN, -11);
        assert_eq!(ERR_FAULT, -14);
        assert_eq!(ERR_INVAL, -22);
        assert_eq!(ERR_NOSYS, -38);
    }

    #[test]
    fn names_and_table_agree_and_are_sorted() {
        assert_eq!(ALL_SYSCALLS.len(), 13);
        let mut prev = 0u64;
        for (i, (n, name)) in ALL_SYSCALLS.iter().enumerate() {
            assert_eq!(syscall_name(*n), *name);
            if i > 0 {
                assert!(*n > prev);
            }
            prev = *n;
        }
        assert_eq!(syscall_name(999), "unknown");
        assert_eq!(syscall_name(1004), "unknown");
    }

    #[test]
    fn lookup_finds_handlers_and_misses_unknowns() {
        static TABLE: &[(u64, &str, SyscallHandler<()>)] = &[
            (SYS_READ, "read", returns_42),
            (SYS_WRITE, "write", returns_42),
            (SYS_MSG_SEND, "msg_send", returns_42),
        ];
        assert!(lookup(TABLE, SYS_READ).is_some());
        assert!(lookup(TABLE, SYS_WRITE).is_some());
        assert!(lookup(TABLE, SYS_MSG_SEND).is_some());
        assert!(lookup(TABLE, SYS_EXIT).is_none());
        assert!(lookup(TABLE, 999).is_none());
        // The found handler really runs.
        let h = lookup(TABLE, SYS_READ).unwrap();
        assert_eq!(h(0, 0, 0, &mut ()), SyscallOutcome::Returned(42));
    }
}

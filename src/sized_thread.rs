//! **Work runs on a stack this crate sized, not on the caller's.**
//!
//! The Python surface used to poll its futures on the calling thread whenever
//! that thread had no tokio context, and the embedded serve ran there too. The
//! calling thread is the host's: on iOS the agent's event loop runs on a
//! 512 KiB thread. Persist measured what the work needs (macOS aarch64,
//! CIRISPersist#1354): a read fits 96 KiB and a signed write through the door
//! 192 KiB in a release build; a debug build needs up to 768 KiB for the
//! write. So a release build left the interpreter about 320 KiB of a 512 KiB
//! thread, and a debug build overflowed it.
//!
//! [`run`] takes the caller's stack out of the question: the closure runs on
//! a thread created here with the stack named, and the caller waits for it.

/// The stack a Python call's future is polled on: the size of the node's own
/// tokio workers, and well over the 768 KiB a debug build needs.
pub const CALL_STACK: usize = 2 * 1024 * 1024;

/// The stack the embedded node runs on: what a process's main thread has on
/// Linux and macOS, which is where the stand-alone binary runs.
pub const SERVE_STACK: usize = 8 * 1024 * 1024;

/// Run `f` on a new thread with `stack` bytes of stack and wait for it.
///
/// # Errors
/// The outer error is the thread not starting; the inner one is `f` panicking
/// (its payload, as [`std::thread::JoinHandle::join`] gives it).
pub fn run<T, F>(name: &str, stack: usize, f: F) -> std::io::Result<std::thread::Result<T>>
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    std::thread::scope(|s| {
        let h = std::thread::Builder::new()
            .name(name.to_owned())
            .stack_size(stack)
            .spawn_scoped(s, f)?;
        Ok(h.join())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Touch `bytes` of stack, a page at a time, and return a sum that
    /// depends on every page so the array is not optimised away.
    #[inline(never)]
    fn use_stack<const N: usize>() -> usize {
        let mut a = [0u8; N];
        let mut i = 0;
        while i < N {
            a[i] = (i / 4096) as u8;
            i += 4096;
        }
        std::hint::black_box(&a).iter().step_by(4096).map(|b| *b as usize).sum()
    }

    /// The property: work that needs more stack than the CALLER has still
    /// runs. The caller here has 256 KiB (half of an iOS event-loop thread);
    /// the work touches 1 MiB. On the caller's own stack that is an overflow.
    #[test]
    fn work_runs_on_the_sized_stack_whatever_the_caller_has() {
        let small = std::thread::Builder::new()
            .name("small-caller".into())
            .stack_size(256 * 1024)
            .spawn(|| run("sized", CALL_STACK, use_stack::<{ 1024 * 1024 }>))
            .expect("the small caller starts");
        let got = small.join().expect("the small caller did not overflow").expect("the sized thread starts");
        assert!(got.expect("the work did not panic") > 0);
    }

    /// The thread carries the name given (it is what a crash report and `top`
    /// show), and a panic comes back as the inner error, not as an abort.
    #[test]
    fn the_thread_is_named_and_a_panic_is_returned() {
        let name = run("ciris-py-call", CALL_STACK, || std::thread::current().name().map(str::to_owned)).unwrap().unwrap();
        assert_eq!(name.as_deref(), Some("ciris-py-call"));
        let r = run("ciris-py-call", CALL_STACK, || -> u8 { panic!("boom") }).unwrap();
        assert!(r.is_err(), "a panic is the inner error");
    }
}

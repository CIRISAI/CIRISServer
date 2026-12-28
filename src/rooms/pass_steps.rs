//! Where a mail pass spent its time, step by step.
//!
//! The slow-pass line named three sums, and the one that grew
//! (`mail_ms`, 9 to 40 s for one envelope on 2026-12-28, after a device was
//! removed) holds a dozen steps. [`mark`] books the time since the last mark
//! under a step's name; it does nothing outside a pass, so a step that routes
//! also take needs no second form.

use std::cell::RefCell;
use std::time::{Duration, Instant};

tokio::task_local! {
    static STEPS: RefCell<Steps>;
}

struct Steps {
    last: Instant,
    took: Vec<(&'static str, Duration, u32)>,
}

impl Steps {
    fn book(&mut self, name: &'static str) {
        let now = Instant::now();
        let d = now.duration_since(self.last);
        self.last = now;
        match self.took.iter_mut().find(|(n, _, _)| *n == name) {
            Some((_, sum, times)) => {
                *sum += d;
                *times += 1;
            }
            None => self.took.push((name, d, 1)),
        }
    }

    /// The steps of 20 ms and more, the longest first, as `name=ms` and
    /// `name=ms/times` for one taken more than once.
    fn line(&self) -> String {
        let mut v: Vec<_> = self.took.iter().filter(|(_, d, _)| d.as_millis() >= 20).collect();
        v.sort_by_key(|(_, d, _)| std::cmp::Reverse(*d));
        v.iter()
            .map(|(n, d, times)| match times {
                1 => format!("{n}={}", d.as_millis()),
                t => format!("{n}={}/{t}", d.as_millis()),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The step that ends here is `name`.
pub(super) fn mark(name: &'static str) {
    let _ = STEPS.try_with(|s| s.borrow_mut().book(name));
}

/// The steps booked so far in this pass; empty outside one.
pub(super) fn line() -> String {
    STEPS.try_with(|s| s.borrow().line()).unwrap_or_default()
}

/// Run a pass with a clock of its own.
pub(super) async fn of_pass<F: std::future::Future>(pass: F) -> F::Output {
    STEPS
        .scope(RefCell::new(Steps { last: Instant::now(), took: Vec::new() }), pass)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_pass_names_its_long_steps_and_nothing_is_booked_outside_one() {
        mark("outside");
        assert_eq!(line(), "");
        let said = of_pass(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            mark("short");
            tokio::time::sleep(Duration::from_millis(60)).await;
            mark("long");
            mark("nothing");
            tokio::time::sleep(Duration::from_millis(30)).await;
            mark("long");
            line()
        })
        .await;
        assert!(said.starts_with("long=") && said.contains("/2 short="), "{said}");
        assert!(!said.contains("nothing") && !said.contains("outside"), "{said}");
        assert_eq!(line(), "");
    }
}

//! Threads that wait for work instead of being started for it.
//!
//! One word of an answer takes a few hundred small jobs, one after another, so
//! starting threads for each would cost more than the work. These spin for a
//! moment after a job, in case the next follows at once, then sleep.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;

type Job = dyn Fn(usize) + Sync;

struct Shared {
    /// Counts jobs; a new value means there is one.
    turn: AtomicUsize,
    job: Mutex<Option<&'static Job>>,
    parts: AtomicUsize,
    next: AtomicUsize,
    busy: AtomicUsize,
    failed: AtomicBool,
    end: AtomicBool,
    asleep: Mutex<()>,
    wake: Condvar,
}

pub struct Pool {
    s: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    /// One job at a time.
    one: Mutex<()>,
}

impl Shared {
    fn work(&self, job: &Job) {
        loop {
            let i = self.next.fetch_add(1, AcqRel);
            if i >= self.parts.load(Acquire) {
                return;
            }
            // A panic must not leave the others waiting for ever.
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(i))).is_err() {
                self.failed.store(true, Release);
            }
        }
    }
}

/// Tell the system that a person is waiting for this thread, so that it runs on
/// the fast cores.
fn hurry() {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn pthread_set_qos_class_self_np(class: u32, relative: i32) -> i32;
        }
        /// `QOS_CLASS_USER_INTERACTIVE`
        const PERSON_WAITING: u32 = 0x21;
        // SAFETY: a documented system call that only concerns this thread.
        unsafe { pthread_set_qos_class_self_np(PERSON_WAITING, 0) };
    }
}

impl Pool {
    pub fn new(threads: usize) -> Pool {
        let s = Arc::new(Shared {
            turn: AtomicUsize::new(0),
            job: Mutex::new(None),
            parts: AtomicUsize::new(0),
            next: AtomicUsize::new(0),
            busy: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            end: AtomicBool::new(false),
            asleep: Mutex::new(()),
            wake: Condvar::new(),
        });
        let each = |_| {
            let s = s.clone();
            std::thread::spawn(move || {
                hurry();
                let mut seen = 0;
                loop {
                    let mut spun = 0;
                    while s.turn.load(Acquire) == seen {
                        if s.end.load(Acquire) {
                            return;
                        }
                        spun += 1;
                        if spun < 20_000 {
                            std::hint::spin_loop();
                        } else {
                            let g = s.asleep.lock().unwrap_or_else(PoisonError::into_inner);
                            if s.turn.load(Acquire) == seen && !s.end.load(Acquire) {
                                let _g = s.wake.wait(g);
                            }
                        }
                    }
                    seen = s.turn.load(Acquire);
                    let job = *s.job.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(job) = job {
                        s.work(job);
                    }
                    s.busy.fetch_sub(1, AcqRel);
                }
            })
        };
        Pool {
            threads: (1..threads.max(1)).map(each).collect(),
            s,
            one: Mutex::new(()),
        }
    }

    /// Run `job(0)`, `job(1)`, ... `job(parts - 1)`, spread over the threads, and
    /// return when all are done.
    pub fn run(&self, parts: usize, job: &(dyn Fn(usize) + Sync)) {
        if self.threads.is_empty() || parts < 2 {
            return (0..parts).for_each(job);
        }
        let _one = self.one.lock().unwrap_or_else(PoisonError::into_inner);
        let s = &self.s;
        // SAFETY: this function doesn't return before every thread has finished
        // with the job and it has been taken out again, so it can't be used
        // after its life ends.
        let job: &'static Job =
            unsafe { std::mem::transmute::<&(dyn Fn(usize) + Sync), &'static Job>(job) };
        *s.job.lock().unwrap_or_else(PoisonError::into_inner) = Some(job);
        s.next.store(0, Release);
        s.parts.store(parts, Release);
        s.busy.store(self.threads.len(), Release);
        {
            let _g = s.asleep.lock().unwrap_or_else(PoisonError::into_inner);
            s.turn.fetch_add(1, AcqRel);
            s.wake.notify_all();
        }
        s.work(job);
        while s.busy.load(Acquire) > 0 {
            std::hint::spin_loop();
        }
        *s.job.lock().unwrap_or_else(PoisonError::into_inner) = None;
        assert!(!s.failed.swap(false, AcqRel), "a part of the work failed");
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.s.end.store(true, Release);
        drop(self.s.asleep.lock());
        self.s.wake.notify_all();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_part_runs_once() {
        for threads in [1, 2, 7] {
            let p = Pool::new(threads);
            for n in [0, 1, 3, 100] {
                for _ in 0..200 {
                    let hits: Vec<AtomicUsize> = (0..n).map(|_| AtomicUsize::new(0)).collect();
                    p.run(n, &|i| {
                        hits[i].fetch_add(1, Relaxed);
                    });
                    assert!(hits.iter().all(|h| h.load(Relaxed) == 1));
                }
            }
            // After sleeping, it still wakes.
            std::thread::sleep(std::time::Duration::from_millis(20));
            let sum = AtomicUsize::new(0);
            p.run(50, &|i| {
                sum.fetch_add(i, Relaxed);
            });
            assert_eq!(sum.load(Relaxed), 1225);
        }
    }

    #[test]
    fn a_failing_part_is_reported_and_the_pool_survives() {
        let p = Pool::new(3);
        let bad = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            p.run(8, &|i| assert!(i != 5))
        }));
        assert!(bad.is_err());
        p.run(8, &|_| {});
    }
}

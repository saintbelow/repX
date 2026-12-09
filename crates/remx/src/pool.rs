//! A small persistent thread pool for data-parallel loops.
//!
//! One token through a 48-layer MoE model is ~1,400 parallel matrix-vector
//! products, so dispatch has to be cheap: workers spin briefly on a
//! generation counter before parking, and tasks are claimed from an atomic
//! counter so fast and slow cores (P/E) share the work evenly.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

type Task = dyn Fn(usize) + Sync;

struct Job {
    f: &'static Task,
    n: usize,
    next: AtomicUsize,
    done: AtomicUsize,
}

impl Job {
    /// Claim and run tasks until none are left. Returns true if this call
    /// completed the job.
    fn work(&self) -> bool {
        let mut finished = false;
        loop {
            let i = self.next.fetch_add(1, Ordering::Relaxed);
            if i >= self.n {
                return finished;
            }
            (self.f)(i);
            if self.done.fetch_add(1, Ordering::AcqRel) + 1 == self.n {
                finished = true;
            }
        }
    }
}

struct Shared {
    gen: AtomicU64,
    job: Mutex<Option<Arc<Job>>>,
    wake: Condvar,
    done_lock: Mutex<()>,
    done: Condvar,
    stop: AtomicBool,
    /// One job at a time (sessions on other threads queue here).
    serial: Mutex<()>,
}

pub struct Pool {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
}

/// Spin iterations before a worker parks (a few tens of microseconds).
const SPIN: u32 = 20_000;

impl Pool {
    /// `threads` total, including the calling thread (so `1` = no workers).
    pub fn new(threads: usize) -> Pool {
        let shared = Arc::new(Shared {
            gen: AtomicU64::new(0),
            job: Mutex::new(None),
            wake: Condvar::new(),
            done_lock: Mutex::new(()),
            done: Condvar::new(),
            stop: AtomicBool::new(false),
            serial: Mutex::new(()),
        });
        let workers = (1..threads.max(1))
            .map(|_| {
                let sh = shared.clone();
                std::thread::spawn(move || worker(sh))
            })
            .collect();
        Pool { shared, workers }
    }

    pub fn threads(&self) -> usize {
        self.workers.len() + 1
    }

    /// Run `f(0..n)` across the pool; returns when every task has finished.
    pub fn run<'a>(&self, n: usize, f: &'a (dyn Fn(usize) + Sync + 'a)) {
        if n == 0 {
            return;
        }
        if self.workers.is_empty() || n == 1 {
            (0..n).for_each(f);
            return;
        }
        // SAFETY: `f` is only called through this job, and this function
        // does not return until `done == n`, i.e. after the last call to `f`
        // has returned. A late worker that picks the job up afterwards finds
        // `next >= n` and never calls `f`.
        let f: &'static Task =
            unsafe { std::mem::transmute::<&'a (dyn Fn(usize) + Sync + 'a), &'static Task>(f) };
        let job = Arc::new(Job {
            f,
            n,
            next: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
        });
        let _serial = self.shared.serial.lock().unwrap();
        {
            // Publish under the lock workers check before sleeping, so a
            // worker can't miss the wake-up between its check and its wait.
            let mut slot = self.shared.job.lock().unwrap();
            *slot = Some(job.clone());
            self.shared.gen.fetch_add(1, Ordering::Release);
        }
        self.shared.wake.notify_all();
        job.work();
        // Wait for stragglers: spin, then sleep on the condvar.
        let mut spins = 0u32;
        while job.done.load(Ordering::Acquire) < n {
            if spins < SPIN {
                spins += 1;
                std::hint::spin_loop();
            } else {
                let g = self.shared.done_lock.lock().unwrap();
                if job.done.load(Ordering::Acquire) < n {
                    let _ = self
                        .shared
                        .done
                        .wait_timeout(g, std::time::Duration::from_micros(200))
                        .unwrap();
                }
            }
        }
        *self.shared.job.lock().unwrap() = None;
    }

    /// Fill `out[i] = f(i)` in parallel, `chunk` items per task.
    pub fn map_into(&self, out: &mut [f32], chunk: usize, f: &(dyn Fn(usize) -> f32 + Sync)) {
        let n = out.len();
        let ptr = SyncPtr(out.as_mut_ptr());
        let chunk = chunk.max(1);
        self.run(n.div_ceil(chunk), &|t| {
            let p = &ptr;
            for i in t * chunk..((t + 1) * chunk).min(n) {
                // SAFETY: tasks cover disjoint index ranges of `out`.
                unsafe { *p.0.add(i) = f(i) };
            }
        });
    }
}

/// A raw pointer that tasks writing disjoint indices may share.
pub(crate) struct SyncPtr<T>(pub *mut T);
unsafe impl<T> Sync for SyncPtr<T> {}
unsafe impl<T> Send for SyncPtr<T> {}

fn worker(sh: Arc<Shared>) {
    let mut seen = sh.gen.load(Ordering::Acquire);
    loop {
        let mut spins = 0u32;
        loop {
            if sh.stop.load(Ordering::Relaxed) {
                return;
            }
            let g = sh.gen.load(Ordering::Acquire);
            if g != seen {
                seen = g;
                break;
            }
            if spins < SPIN {
                spins += 1;
                std::hint::spin_loop();
            } else {
                let guard = sh.job.lock().unwrap();
                if sh.gen.load(Ordering::Acquire) == seen && !sh.stop.load(Ordering::Relaxed) {
                    drop(sh.wake.wait(guard).unwrap());
                }
                spins = 0;
            }
        }
        let job = sh.job.lock().unwrap().clone();
        if let Some(job) = job {
            if job.work() {
                let _g = sh.done_lock.lock().unwrap();
                sh.done.notify_all();
            }
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        {
            let _g = self.shared.job.lock().unwrap();
            self.shared.wake.notify_all();
        }
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_every_task_once_across_many_jobs() {
        let pool = Pool::new(4);
        for round in 0..300usize {
            let hits: Vec<AtomicUsize> = (0..round % 97 + 1).map(|_| AtomicUsize::new(0)).collect();
            pool.run(hits.len(), &|i| {
                hits[i].fetch_add(1, Ordering::Relaxed);
            });
            assert!(
                hits.iter().all(|h| h.load(Ordering::Relaxed) == 1),
                "round {round}"
            );
        }
        let mut out = vec![0f32; 1000];
        pool.map_into(&mut out, 7, &|i| i as f32 * 2.0);
        assert!(out.iter().enumerate().all(|(i, &v)| v == i as f32 * 2.0));
    }

    #[test]
    fn single_thread_pool_runs_inline() {
        let pool = Pool::new(1);
        let mut out = vec![0f32; 10];
        pool.map_into(&mut out, 3, &|i| i as f32);
        assert_eq!(out[9], 9.0);
    }
}

//! Bounded task admission around reusable Rayon CPU workers.

use std::{
    fmt,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Condvar, Mutex, OnceLock},
    thread,
};

use rayon::{ThreadPool, ThreadPoolBuilder};

use crate::ExecutionError;

struct PoolInner {
    workers: ThreadPool,
    queued: Mutex<usize>,
    available: Condvar,
    // Field drop order terminates Rayon before joining its OS threads.
    _threads: WorkerThreads,
}

struct WorkerThreads(Vec<thread::JoinHandle<()>>);

impl Drop for WorkerThreads {
    fn drop(&mut self) {
        for worker in self.0.drain(..) {
            let _ = worker.join();
        }
    }
}

/// A fixed-width, bounded, reusable process-local CPU worker pool.
///
/// External batches share a bounded task queue; nested worker batches run inline.
/// Rayon joins each batch before returning results in input order.
#[derive(Clone)]
pub struct ExecutionPool {
    inner: Arc<PoolInner>,
}

impl fmt::Debug for ExecutionPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExecutionPool")
            .field("workers", &self.worker_count())
            .finish_non_exhaustive()
    }
}

impl ExecutionPool {
    /// Creates a reusable pool. A zero width is normalized to one worker.
    ///
    /// # Panics
    /// Panics when the operating system cannot create the requested fixed workers.
    #[must_use]
    pub fn new(workers: usize) -> Self {
        let mut threads = WorkerThreads(Vec::with_capacity(workers.max(1)));
        let workers = ThreadPoolBuilder::new()
            .num_threads(workers.max(1))
            .thread_name(|index| format!("guppy-execution-{index}"))
            .spawn_handler(|worker| {
                let mut builder = thread::Builder::new();
                if let Some(name) = worker.name() {
                    builder = builder.name(name.to_owned());
                }
                threads.0.push(builder.spawn(move || worker.run())?);
                Ok(())
            })
            .build()
            .unwrap_or_else(|error| panic!("failed to create execution worker: {error}"));
        Self {
            inner: Arc::new(PoolInner {
                workers,
                queued: Mutex::new(0),
                available: Condvar::new(),
                _threads: threads,
            }),
        }
    }

    /// Returns the process-wide pool used by ordinary runtime entry points.
    #[must_use]
    pub fn global() -> Self {
        static GLOBAL: OnceLock<ExecutionPool> = OnceLock::new();
        GLOBAL
            .get_or_init(|| {
                let workers = thread::available_parallelism().map_or(1, usize::from);
                Self::new(workers)
            })
            .clone()
    }

    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.inner.workers.current_num_threads()
    }

    pub(crate) fn map_ordered<I, O, F>(
        &self,
        inputs: Vec<I>,
        operation: F,
    ) -> Result<Vec<O>, ExecutionError>
    where
        I: Send + 'static,
        O: Send + 'static,
        F: Fn(I) -> O + Send + Sync + 'static,
    {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let apply = |input| {
            catch_unwind(AssertUnwindSafe(|| operation(input)))
                .map_err(|_| ExecutionError::WorkerPanicked)
        };
        // Cross-pool nested calls also run inline, avoiding cyclic admission waits.
        if rayon::current_thread_index().is_some() {
            return inputs.into_iter().map(apply).collect();
        }
        let capacity = self.worker_count().saturating_mul(4);
        let chunk_size = inputs.len().div_ceil(capacity);
        let task_count = inputs.len();
        let mut results = (0..task_count.div_ceil(chunk_size))
            .map(|_| Vec::new())
            .collect::<Vec<_>>();
        let mut inputs = inputs.into_iter();
        // Submission stays on the caller so queue backpressure cannot block workers.
        self.inner.workers.in_place_scope_fifo(|scope| {
            for output in &mut results {
                let mut queued = self
                    .inner
                    .queued
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while *queued == capacity {
                    queued = self
                        .inner
                        .available
                        .wait(queued)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                *queued += 1;
                drop(queued);
                let chunk = inputs.by_ref().take(chunk_size).collect::<Vec<_>>();
                let apply = &apply;
                scope.spawn_fifo(move |_| {
                    let mut queued = self
                        .inner
                        .queued
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *queued -= 1;
                    self.inner.available.notify_one();
                    drop(queued);
                    *output = chunk.into_iter().map(apply).collect();
                });
            }
        });
        let mut ordered = Vec::with_capacity(task_count);
        for result in results.into_iter().flatten() {
            ordered.push(result?);
        }
        Ok(ordered)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        collections::BTreeMap,
        sync::{
            Barrier,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    fn reversed_completion_preserves_input_order_and_first_input_error() {
        let pool = ExecutionPool::new(2);
        let (finished_second, second_done) = mpsc::channel();
        let second_done = Mutex::new(second_done);
        let results = pool
            .map_ordered(vec![0, 1], move |index| {
                if index == 0 {
                    second_done
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .unwrap();
                    Err::<(), _>("first")
                } else {
                    finished_second.send(()).unwrap();
                    Err("second")
                }
            })
            .unwrap();
        assert_eq!(results, [Err("first"), Err("second")]);
        assert_eq!(
            results.into_iter().collect::<Result<Vec<_>, _>>(),
            Err("first")
        );
    }

    #[test]
    fn independent_batch_uses_idle_worker_before_slow_batch_finishes() {
        let pool = ExecutionPool::new(2);
        let slow_pool = pool.clone();
        let (started, ready) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let resume = Mutex::new(resume);
        let slow = thread::spawn(move || {
            slow_pool.map_ordered(vec![0], move |value| {
                started.send(()).unwrap();
                resume.lock().unwrap().recv().unwrap();
                value
            })
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let (finished, completed) = mpsc::channel();
        let fast = thread::spawn(move || {
            finished
                .send(pool.map_ordered(vec![1], |value| value + 1))
                .unwrap();
        });
        let result = completed.recv_timeout(Duration::from_secs(5));
        // Always release the slow task, including when the regression recurs.
        release.send(()).unwrap();
        assert_eq!(slow.join().unwrap().unwrap(), [0]);
        fast.join().unwrap();
        assert_eq!(result.unwrap().unwrap(), [2]);
    }

    #[test]
    fn saturated_queue_bounds_admission_and_eventually_finishes_every_batch() {
        let pool = ExecutionPool::new(2);
        let barrier = Arc::new(Barrier::new(3));
        let blocked_pool = pool.clone();
        let blocked_workers = Arc::clone(&barrier);
        let (started, ready) = mpsc::channel();
        let blocked = thread::spawn(move || {
            blocked_pool.map_ordered(vec![0, 1], move |value| {
                started.send(()).unwrap();
                blocked_workers.wait();
                value
            })
        });
        for _ in 0..2 {
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        let batches = (0..16)
            .map(|value| {
                let pool = pool.clone();
                thread::spawn(move || pool.map_ordered(vec![value], |value| value * 2))
            })
            .collect::<Vec<_>>();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut queued;
        loop {
            queued = *pool.inner.queued.lock().unwrap();
            if queued >= 8 || Instant::now() >= deadline {
                break;
            }
            thread::yield_now();
        }
        barrier.wait();
        assert_eq!(blocked.join().unwrap().unwrap(), [0, 1]);
        for (index, batch) in batches.into_iter().enumerate() {
            assert_eq!(batch.join().unwrap().unwrap(), [index * 2]);
        }
        assert_eq!(queued, 8);
        assert_eq!(*pool.inner.queued.lock().unwrap(), 0);
    }

    #[test]
    fn last_pool_reference_joins_worker_thread_destructors() {
        struct ExitMarker(Arc<AtomicUsize>);
        impl Drop for ExitMarker {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        thread_local! {
            static EXIT_MARKER: RefCell<Option<ExitMarker>> = const { RefCell::new(None) };
        }
        let exited = Arc::new(AtomicUsize::new(0));
        let pool = ExecutionPool::new(2);
        pool.inner.workers.broadcast(|_| {
            EXIT_MARKER.with(|marker| *marker.borrow_mut() = Some(ExitMarker(Arc::clone(&exited))));
        });
        let last = pool.clone();
        drop(pool);
        assert_eq!(exited.load(Ordering::SeqCst), 0);
        drop(last);
        assert_eq!(exited.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn completed_batch_releases_captured_overlay() {
        let pool = ExecutionPool::new(2);
        let mut changes = Arc::new(
            (0..128)
                .map(|index| (index, index))
                .collect::<BTreeMap<_, _>>(),
        );
        let original = Arc::as_ptr(&changes);
        let captured = Arc::clone(&changes);
        assert_eq!(
            pool.map_ordered(vec![0, 1], move |index| (index, captured.len()))
                .unwrap(),
            [(0, 128), (1, 128)],
        );
        assert_eq!(Arc::strong_count(&changes), 1);
        Arc::make_mut(&mut changes).insert(128, 128);
        assert!(std::ptr::eq(Arc::as_ptr(&changes), original));
    }

    #[test]
    fn panicked_batch_joins_all_work_and_pool_remains_available() {
        let pool = ExecutionPool::new(2);
        let completed = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&completed);
        assert!(matches!(
            pool.map_ordered((0..32).collect(), move |index| {
                count.fetch_add(1, Ordering::Relaxed);
                assert_ne!(index, 7, "injected worker panic");
                index
            }),
            Err(ExecutionError::WorkerPanicked),
        ));
        assert_eq!(completed.load(Ordering::Relaxed), 32);
        let nested_pool = pool.clone();
        let other = ExecutionPool::new(1);
        assert_eq!(
            pool.map_ordered(vec![3, 1, 2], move |index| {
                other.map_ordered(vec![index], |index| index * 2).unwrap()[0]
                    + nested_pool.map_ordered(vec![index], |index| index).unwrap()[0]
            })
            .unwrap(),
            [9, 3, 6],
        );
    }
}

//! Reusable bounded CPU workers for verification and deterministic execution.

use std::{
    cell::Cell,
    fmt,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, OnceLock,
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
};

use crate::ExecutionError;

type Job = Box<dyn FnOnce() + Send + 'static>;

enum Message {
    Run(Job),
    Shutdown,
}

thread_local! {
    static IN_EXECUTION_POOL: Cell<bool> = const { Cell::new(false) };
    #[cfg(test)]
    static RESULT_TAIL_PAUSE: std::cell::RefCell<Option<(SyncSender<()>, Receiver<()>)>> =
        const { std::cell::RefCell::new(None) };
}

struct PoolInner {
    sender: SyncSender<Message>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    width: usize,
}

impl Drop for PoolInner {
    fn drop(&mut self) {
        for _ in 0..self.width {
            if self.sender.send(Message::Shutdown).is_err() {
                break;
            }
        }
        let workers = self
            .workers
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for worker in workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// A fixed-width, bounded, reusable process-local CPU worker pool.
///
/// Owns its queue and returns batch results in input order. Nested worker batches
/// run inline to avoid pool deadlock.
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
        let width = workers.max(1);
        let queue_capacity = width.saturating_mul(4).max(width);
        let (sender, receiver) = mpsc::sync_channel(queue_capacity);
        let receiver = Arc::new(Mutex::new(receiver));
        let mut handles = Vec::with_capacity(width);
        for index in 0..width {
            let receiver = Arc::clone(&receiver);
            let handle = thread::Builder::new()
                .name(format!("guppy-execution-{index}"))
                .spawn(move || worker_loop(&receiver))
                .unwrap_or_else(|error| panic!("failed to create execution worker: {error}"));
            handles.push(handle);
        }
        Self {
            inner: Arc::new(PoolInner {
                sender,
                workers: Mutex::new(handles),
                width,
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
        self.inner.width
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
        let nested = IN_EXECUTION_POOL.with(Cell::get);
        if nested {
            return inputs
                .into_iter()
                .map(|input| {
                    catch_unwind(AssertUnwindSafe(|| operation(input)))
                        .map_err(|_| ExecutionError::WorkerPanicked)
                })
                .collect();
        }

        let task_count = inputs.len();
        let target_chunks = task_count.min(self.inner.width.saturating_mul(4).max(1));
        let chunk_size = task_count.div_ceil(target_chunks);
        let chunk_count = task_count.div_ceil(chunk_size);
        let operation = Arc::new(operation);
        // Keep scheduling and return-path allocations proportional to the
        // worker pool rather than to the transaction count. Each chunk still
        // catches panics per input so deterministic error ordering is intact.
        let (result_sender, result_receiver) = mpsc::sync_channel(chunk_count);
        let mut inputs = inputs.into_iter();
        for chunk_index in 0..chunk_count {
            let chunk = inputs.by_ref().take(chunk_size).collect::<Vec<_>>();
            let operation = Arc::clone(&operation);
            let result_sender = result_sender.clone();
            self.inner
                .sender
                .send(Message::Run(Box::new(move || {
                    let results = chunk
                        .into_iter()
                        .map(|input| {
                            catch_unwind(AssertUnwindSafe(|| operation(input)))
                                .map_err(|_| ExecutionError::WorkerPanicked)
                        })
                        .collect();
                    // The caller may immediately mutate a captured Arc-backed
                    // execution overlay after receiving the final result.
                    drop(operation);
                    let _ = result_sender.send((chunk_index, results));
                    #[cfg(test)]
                    RESULT_TAIL_PAUSE.with(|pause| {
                        if let Some((reached, resume)) = pause.take() {
                            let _ = reached.send(());
                            let _ = resume.recv();
                        }
                    });
                })))
                .map_err(|_| ExecutionError::WorkerUnavailable)?;
        }
        drop(result_sender);
        collect_ordered(task_count, chunk_count, &result_receiver)
    }
}

fn worker_loop(receiver: &Arc<Mutex<Receiver<Message>>>) {
    loop {
        let message = receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv();
        match message {
            Ok(Message::Run(job)) => {
                IN_EXECUTION_POOL.with(|in_pool| {
                    let previous = in_pool.replace(true);
                    let _ = catch_unwind(AssertUnwindSafe(job));
                    in_pool.set(previous);
                });
            }
            Ok(Message::Shutdown) | Err(_) => return,
        }
    }
}

fn collect_ordered<O>(
    task_count: usize,
    chunk_count: usize,
    receiver: &Receiver<(usize, Vec<Result<O, ExecutionError>>)>,
) -> Result<Vec<O>, ExecutionError> {
    let mut completed = std::iter::repeat_with(|| None)
        .take(chunk_count)
        .collect::<Vec<_>>();
    for _ in 0..chunk_count {
        let (index, result) = receiver
            .recv()
            .map_err(|_| ExecutionError::WorkerUnavailable)?;
        completed[index] = Some(result);
    }
    let mut ordered = Vec::with_capacity(task_count);
    for chunk in completed {
        for result in chunk.ok_or(ExecutionError::WorkerUnavailable)? {
            ordered.push(result?);
        }
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, time::Duration};

    use super::*;

    #[test]
    fn completed_batch_releases_captured_overlay_before_worker_tail() {
        let pool = ExecutionPool::new(2);
        let mut changes = Arc::new(
            (0..128)
                .map(|index| (index, index))
                .collect::<BTreeMap<_, _>>(),
        );
        let original = Arc::as_ptr(&changes);
        let captured = Arc::clone(&changes);
        let (reached_sender, reached_receiver) = mpsc::sync_channel(2);
        let (completed_sender, completed_receiver) = mpsc::sync_channel(1);
        let mut resumes = Vec::new();
        let inputs = (0..2)
            .map(|index| {
                let (resume_sender, resume_receiver) = mpsc::sync_channel(1);
                resumes.push(resume_sender);
                (index, resume_receiver)
            })
            .collect();
        let caller = thread::spawn(move || {
            let result = pool.map_ordered(inputs, move |(index, resume)| {
                RESULT_TAIL_PAUSE.with(|pause| {
                    *pause.borrow_mut() = Some((reached_sender.clone(), resume));
                });
                (index, captured.len())
            });
            let _ = completed_sender.send(result);
        });

        for _ in 0..2 {
            reached_receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("worker paused after publishing its result");
        }
        let completed = completed_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("batch returns while workers are paused");
        let owners = Arc::strong_count(&changes);
        Arc::make_mut(&mut changes).insert(128, 128);
        let reused_overlay = std::ptr::eq(Arc::as_ptr(&changes), original);
        for resume in resumes {
            let _ = resume.send(());
        }
        caller.join().expect("batch caller completes");

        assert_eq!(completed.expect("completed batch"), [(0, 128), (1, 128)]);
        assert_eq!(
            owners, 1,
            "workers must release the shared operation before returning results"
        );
        assert!(
            reused_overlay,
            "merging the next wave must not clone the accumulated overlay"
        );
    }
}

//! I/O processing thread for virtio devices.
//!
//! This module provides a separate thread for processing virtqueue requests
//! when using ioeventfd. The thread polls the eventfds and processes queues
//! while the vCPU continues running.
//!
//! # Architecture
//!
//! ```text
//! Main Thread (vCPU)          I/O Thread
//! ─────────────────          ──────────────
//!      vcpu.run() ───────────> polls eventfds
//!           │                       │
//!      MMIO exits                   │ eventfd signaled
//!           │                       ▼
//!           │               process_queue()
//!           │               update used ring
//!           │               set interrupt_status
//!           │                       │
//!      read INTERRUPT_STATUS <──────┘
//! ```
//!
//! # Device Configuration
//!
//! The I/O thread supports variable numbers of devices per operation:
//! - `info`: 1 read-only input device
//! - `copy`: 1 read-only input + 1 read-write output
//! - Future operations may use multiple input devices (e.g., for backing files)

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use log::warn;
use vm_memory::GuestMemoryMmap;

use crate::ioevent::IoEvent;
use crate::stats::VmmStats;
use crate::virtio::VirtioBlockDevice;

/// The signal that takes the vCPU thread out of `KVM_RUN`.
///
/// `SIGUSR1` is what QEMU uses for the same job (its `SIG_IPI`). The
/// handler does nothing: interrupting the ioctl is the whole point, and
/// `KVM_RUN` returning `EINTR` is what the run loop needs to see.
const KICK_SIGNAL: libc::c_int = libc::SIGUSR1;

/// How long one `epoll_wait` waits before the I/O loop looks around:
/// at the `running` flag, and at whether a recorded failure still needs
/// kicking. Also the cadence [`kick_until_seen`] uses, so an exit from
/// outside the loop repeats its kick at the same rate the loop would.
const POLL_TIMEOUT_MS: libc::c_int = 100;

static KICK_HANDLER: Once = Once::new();

/// Whether [`arm_kick_signal`] installed the handler.
static KICK_ARMED: AtomicBool = AtomicBool::new(false);

extern "C" fn kick_handler(_signum: libc::c_int) {}

/// Install the kick handler, once per process; report whether kicking
/// is now safe.
///
/// The default action for `SIGUSR1` is to terminate the process, so a
/// kick sent before the handler is installed would kill the run instead
/// of ending the wait. Nothing may kick until this has returned true.
fn arm_kick_signal() -> bool {
    KICK_HANDLER.call_once(|| {
        // SAFETY: `action` is fully initialized before sigaction reads
        // it, and sigaction is given a valid pointer to it and a null
        // old-action pointer.
        let installed = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = kick_handler as *const () as libc::sighandler_t;
            // SA_RESTART does not stop the kick working: KVM returns
            // -EINTR from KVM_RUN when a signal is pending, rather than
            // the ERESTARTSYS that asks the kernel to restart the call,
            // so the ioctl always comes back to the run loop. (Nor is
            // poll(2), which the test for this blocks in, ever
            // restarted.) What it does is keep a kick that lands after
            // the vCPU has left KVM_RUN from failing whatever else that
            // thread is doing -- a read, a close, the output cleanup --
            // with a spurious EINTR.
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(KICK_SIGNAL, &action, std::ptr::null_mut()) == 0
        };
        if !installed {
            // Without the handler nothing may kick, so a virtqueue the
            // host cannot read goes back to hanging the run. Say so now,
            // since the hang itself will say nothing.
            warn!(
                "could not install the vCPU kick handler: {}; a virtqueue \
                 the host cannot read will hang the run",
                std::io::Error::last_os_error()
            );
        }
        KICK_ARMED.store(installed, Ordering::SeqCst);
    });
    KICK_ARMED.load(Ordering::SeqCst)
}

/// A failure the I/O thread has no other way to report.
///
/// `VirtioBlockDevice::process_queue` completes a request it cannot
/// *service* with an error status, which the guest sees. A virtqueue it
/// cannot *read* -- a malformed descriptor chain, or a descriptor naming
/// an address outside guest memory -- is different: there is no status
/// descriptor it can trust, so nothing is written to the used ring and
/// the guest's wait for that request never ends. Since the guest's wait
/// became unbounded that is a hang rather than a bogus timeout, and the
/// I/O thread cannot fail the run by itself (issue #932).
///
/// So the failure is carried here instead. The I/O thread records it and
/// kicks the vCPU out of `KVM_RUN`; the run loop sees the interrupt,
/// finds the message and fails the run with it. That also makes the two
/// queue-service paths agree, where before the behaviour depended on
/// whether `IoEvent::register` had succeeded: the vCPU-exit fallback
/// propagated the same error and did fail the run.
///
/// Every trigger is an instar bug rather than anything a hostile image
/// can ask for -- the guest builds its own descriptor chains, and their
/// addresses come from its own fixed DMA pool -- so this is about
/// failing honestly rather than about defence.
///
/// Every way the thread can stop serving a queue is carried the same
/// way, because the guest's wait is unbounded: anything that ends the
/// polling without ending the run is a hang. Each of the loop's exits
/// records here, and [`IoThread::new`] backs them with a catch for a
/// panic that unwinds past all of them.
pub struct FatalIoError {
    /// The first failure recorded. Later ones are dropped: the first is
    /// the one that explains the run, and the queue may well fail again
    /// in the same way before the vCPU gets out of `KVM_RUN`.
    message: Mutex<Option<String>>,
    /// Whether `message` holds a failure. Kept beside it so the run
    /// loop can ask on every vCPU exit without taking the lock.
    recorded: AtomicBool,
    /// Whether the run loop has read the failure. Once it has, the
    /// kick has done its job and the I/O loop stops sending it.
    observed: AtomicBool,
    /// The thread to kick, captured when the I/O thread is created,
    /// which every operation does on the thread that then runs the vCPU.
    vcpu_thread: libc::pthread_t,
    /// Whether the kick signal has a handler, so sending it ends a wait
    /// rather than killing the process.
    kick_armed: bool,
}

impl FatalIoError {
    /// Capture the calling thread as the one to kick.
    fn for_this_thread() -> Self {
        Self {
            message: Mutex::new(None),
            recorded: AtomicBool::new(false),
            observed: AtomicBool::new(false),
            // SAFETY: pthread_self takes no arguments and cannot fail.
            vcpu_thread: unsafe { libc::pthread_self() },
            kick_armed: arm_kick_signal(),
        }
    }

    /// Record a failure and kick the vCPU thread.
    fn record(&self, message: String) {
        if let Ok(mut slot) = self.message.lock() {
            if slot.is_none() {
                *slot = Some(message);
            }
        }
        self.recorded.store(true, Ordering::Release);
        self.kick();
    }

    /// Take the vCPU out of `KVM_RUN`, if there is a failure to see.
    ///
    /// Sent repeatedly rather than once: a signal that arrives in the
    /// moment before the vCPU enters `KVM_RUN` is simply lost, and the
    /// guest would then spin on a request that will never complete. The
    /// I/O loop calls this on every wake while a failure is recorded, so
    /// the next one lands.
    fn kick(&self) {
        if !self.kick_armed {
            return;
        }
        // SAFETY: `vcpu_thread` is the id of the thread that created
        // this I/O thread, which outlives it: the run loop owns the
        // `IoThread` and joins it before returning. The signal has a
        // handler (`kick_armed`).
        unsafe {
            libc::pthread_kill(self.vcpu_thread, KICK_SIGNAL);
        }
    }

    /// Whether a failure has been recorded.
    fn is_set(&self) -> bool {
        self.recorded.load(Ordering::Acquire)
    }

    /// Whether the vCPU still has to be taken out of `KVM_RUN`: a
    /// failure is recorded and the run loop has not read it yet.
    fn needs_kick(&self) -> bool {
        self.is_set() && !self.observed.load(Ordering::Acquire)
    }

    /// The recorded failure, if any.
    pub fn message(&self) -> Option<String> {
        self.message.lock().ok().and_then(|m| m.clone())
    }

    /// The recorded failure, if any, as read by the run loop -- which
    /// ends the kicking, since the vCPU is out of `KVM_RUN` and the
    /// failure is in hand.
    fn observe(&self) -> Option<String> {
        if !self.is_set() {
            return None;
        }
        self.observed.store(true, Ordering::Release);
        self.message()
    }
}

/// Record that the I/O thread stopped when the run still needed it.
///
/// `panicked` says whether [`IoThread::io_loop`] unwound rather than
/// returning. A panic is recorded whatever `running` says, because it
/// is a bug either way; a clean return is recorded only while the run
/// is still going, since that is what [`IoThread::stop`] asks for.
///
/// Nothing here can displace a failure the loop recorded itself, which
/// is what names what actually went wrong: `record` keeps the first
/// message and drops every later one. So there is no `is_set` guard --
/// one was written and mutation testing showed it changed nothing,
/// because the rule it was enforcing is `record`'s own.
fn record_lost_io_thread(running: &AtomicBool, fatal: &FatalIoError, panicked: bool) {
    if panicked {
        // The panic hook has already printed the payload and its
        // location to stderr; this is what fails the run.
        fatal.record(
            "the host's I/O thread panicked while serving the guest's requests".to_string(),
        );
    } else if running.load(Ordering::Acquire) {
        fatal.record("the host's I/O thread stopped before the run ended".to_string());
    }
}

/// Keep kicking a recorded failure until the run loop has read it.
///
/// The I/O loop sends the repeat kick itself, once per `epoll_wait`
/// timeout, because a signal that lands in the moment before the vCPU
/// enters `KVM_RUN` is lost. An exit from *outside* that loop -- a
/// failure setting it up, a panic, or the loop breaking -- has no such
/// timeout left to hang the repeat on, so one kick would be all the
/// failure ever got and a guest already waiting on a request would wait
/// for ever.
///
/// Bounded by `running`, which [`IoThread::stop`] clears before it
/// joins, so the join waits at most one cadence.
///
/// For the setup-time exits (no devices, epoll setup) the kick can arrive
/// before the vCPU has first entered `KVM_RUN`, or while it is still
/// being configured. That is harmless: `SA_RESTART` is installed and the
/// setup ioctls are not interrupted by it, and the repeat covers a kick
/// that lands before the vCPU is in `KVM_RUN`.
fn kick_until_seen(running: &AtomicBool, fatal: &FatalIoError) {
    while running.load(Ordering::Acquire) && fatal.needs_kick() {
        thread::sleep(Duration::from_millis(POLL_TIMEOUT_MS as u64));
        fatal.kick();
    }
}

/// Role of a virtio-block device in an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRole {
    /// Primary input device (read-only).
    Input,
    /// Output device (read-write).
    Output,
    /// Backing file device (read-only, for COW images).
    /// The u32 is the backing level (0 = immediate backing, 1 = backing's backing, etc.)
    /// Reserved for future use when handling COW image chains.
    #[allow(dead_code)]
    Backing(u32),
}

impl DeviceRole {
    /// Returns true if this device role primarily performs reads.
    pub fn is_read_device(&self) -> bool {
        matches!(self, DeviceRole::Input | DeviceRole::Backing(_))
    }

    /// Returns true if this device role primarily performs writes.
    pub fn is_write_device(&self) -> bool {
        matches!(self, DeviceRole::Output)
    }
}

/// A configured device with its eventfd for the I/O thread.
pub struct IoDevice {
    /// Role of this device in the operation.
    pub role: DeviceRole,
    /// The virtio-block device (shared with main thread for MMIO handling).
    pub device: SharedDevice,
    /// The ioeventfd for queue notifications.
    pub ioevent: IoEvent,
}

/// Handle to the I/O processing thread.
pub struct IoThread {
    handle: Option<JoinHandle<()>>,
    running: Arc<AtomicBool>,
    fatal: Arc<FatalIoError>,
}

/// Shared state for a virtio device that can be accessed from multiple threads.
pub type SharedDevice = Arc<Mutex<VirtioBlockDevice>>;

/// Shared statistics that can be accessed from multiple threads.
pub type SharedStats = Arc<Mutex<VmmStats>>;

impl IoThread {
    /// Create and start a new I/O processing thread for the given devices.
    ///
    /// The thread will poll the eventfds and process queues until `stop()` is called.
    /// Supports any number of devices with different roles.
    pub fn new(
        devices: Vec<IoDevice>,
        guest_mem: Arc<GuestMemoryMmap>,
        stats: SharedStats,
    ) -> Self {
        let running = Arc::new(AtomicBool::new(true));
        let running_clone = running.clone();

        // Captured here, on the caller's thread, because every operation
        // creates its I/O thread on the thread that then runs the vCPU.
        let fatal = Arc::new(FatalIoError::for_this_thread());
        let fatal_clone = Arc::clone(&fatal);

        let handle = thread::spawn(move || {
            // The loop's own exits each record what went wrong. This is
            // the backstop for the two that cannot: a panic inside
            // `process_queue`, which unwinds past every one of them, and
            // any future exit added without a `record`. Both leave a
            // guest waiting on a request nothing will ever complete, and
            // the host build is not `panic=abort`, so without this the
            // thread is simply gone and `run_guest` never learns why
            // (issue #1163).
            let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                Self::io_loop(
                    Arc::clone(&running_clone),
                    devices,
                    guest_mem,
                    stats,
                    Arc::clone(&fatal_clone),
                );
            }));
            record_lost_io_thread(&running_clone, &fatal_clone, outcome.is_err());
            kick_until_seen(&running_clone, &fatal_clone);
        });

        Self {
            handle: Some(handle),
            running,
            fatal,
        }
    }

    /// The failure the I/O thread could not report any other way.
    ///
    /// The run loop reads this every time its vCPU comes out of
    /// `KVM_RUN`, which is how a recorded failure reaches the user
    /// instead of hanging the run. Reading it stops the kick. Cheap
    /// when nothing is recorded: one atomic load, no lock.
    pub fn fatal_error(&self) -> Option<String> {
        self.fatal.observe()
    }

    /// The main I/O processing loop.
    fn io_loop(
        running: Arc<AtomicBool>,
        devices: Vec<IoDevice>,
        guest_mem: Arc<GuestMemoryMmap>,
        stats: SharedStats,
        fatal: Arc<FatalIoError>,
    ) {
        // Recorded, never printed: a message on stderr does not fail the
        // run, and a guest whose virtqueue nothing is polling waits for
        // ever.
        if devices.is_empty() {
            fatal.record("the host's I/O thread was started with no devices".to_string());
            return;
        }

        // Build a map from eventfd raw_fd to device index for quick lookup
        let mut fd_to_device: HashMap<i32, usize> = HashMap::new();
        for (idx, dev) in devices.iter().enumerate() {
            fd_to_device.insert(dev.ioevent.as_raw_fd(), idx);
        }

        // Set up epoll to wait on all eventfds
        let epoll_fd = match Self::setup_epoll(&devices) {
            Ok(fd) => fd,
            Err(e) => {
                fatal.record(format!(
                    "the host could not watch the guest's virtqueues for notifications: {e}"
                ));
                return;
            }
        };

        // Allocate enough space for all devices
        let max_events = devices.len();
        let mut events: Vec<libc::epoll_event> =
            vec![libc::epoll_event { events: 0, u64: 0 }; max_events];

        while running.load(Ordering::Acquire) {
            // Keep kicking while a failure is recorded and the run loop
            // has not read it yet. The vCPU may have been between
            // two `KVM_RUN` entries when the first kick was sent, in
            // which case the signal was lost and the guest is spinning
            // on a request that will never complete; the next kick, one
            // epoll timeout later, lands.
            if fatal.needs_kick() {
                fatal.kick();
            }

            // Wait for events with a timeout (so we can check `running`)
            // SAFETY: epoll_fd is a valid epoll FD from epoll_create1().
            // events has capacity for max_events epoll_event structs.
            let nfds = unsafe {
                libc::epoll_wait(
                    epoll_fd,
                    events.as_mut_ptr(),
                    max_events as i32,
                    POLL_TIMEOUT_MS,
                )
            };

            if nfds < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                fatal.record(format!(
                    "the host's wait for a virtqueue notification failed: {err}"
                ));
                break;
            }

            for event in events.iter().take(nfds as usize) {
                let fd = event.u64 as i32;

                // Look up which device this eventfd belongs to
                if let Some(&dev_idx) = fd_to_device.get(&fd) {
                    let io_device = &devices[dev_idx];

                    // Consume the eventfd
                    let _ = io_device.ioevent.poll();

                    // Process the queue. A poisoned lock means another
                    // thread panicked holding this device, and the
                    // request in the queue is one the guest is waiting
                    // on, so it fails the run (issue #1163).
                    let Ok(mut device) = io_device.device.lock() else {
                        fatal.record(format!(
                            "the host could not reach device {dev_idx}: its lock was \
                             poisoned by an earlier panic"
                        ));
                        continue;
                    };
                    device.set_queue_notify();
                    match device.process_queue(&guest_mem) {
                        Ok(io_stats) => {
                            if let Ok(mut s) = stats.lock() {
                                // Record stats based on device role
                                if io_device.role.is_read_device() {
                                    s.record_read(io_stats.bytes_read, io_stats.sectors_read);
                                }
                                if io_device.role.is_write_device() {
                                    s.record_write(
                                        io_stats.bytes_written,
                                        io_stats.sectors_written,
                                    );
                                }
                            }
                        }
                        // A request this device could not service is
                        // completed with an error status and never
                        // reaches here, so what does is a virtqueue
                        // the device could not read: a malformed
                        // descriptor chain or an unmapped guest
                        // address. Nothing was written to the used
                        // ring, so the guest's wait for this request
                        // will not end on its own. Hand the failure
                        // to the run loop, which is the only place
                        // that can fail the run, and take the vCPU
                        // out of `KVM_RUN` so it gets there.
                        Err(e) => {
                            fatal.record(format!(
                                "the host could not read device {dev_idx}'s virtqueue: {e}"
                            ));
                        }
                    }
                }
            }
        }

        // Clean up
        // SAFETY: epoll_fd is a valid open FD, closed exactly once here.
        unsafe {
            libc::close(epoll_fd);
        }
    }

    /// Set up epoll to monitor all device eventfds.
    fn setup_epoll(devices: &[IoDevice]) -> std::io::Result<libc::c_int> {
        // SAFETY: epoll_create1 is a simple syscall; return value is
        // checked for errors immediately below.
        let epoll_fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        for io_device in devices {
            let mut event = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: io_device.ioevent.as_raw_fd() as u64,
            };
            // SAFETY: epoll_fd and ioevent FD are valid; event struct is
            // fully initialized on the stack. Error checked below.
            if unsafe {
                libc::epoll_ctl(
                    epoll_fd,
                    libc::EPOLL_CTL_ADD,
                    io_device.ioevent.as_raw_fd(),
                    &mut event,
                )
            } < 0
            {
                // SAFETY: epoll_fd is valid; closing on error before return.
                unsafe { libc::close(epoll_fd) };
                return Err(std::io::Error::last_os_error());
            }
        }

        Ok(epoll_fd)
    }

    /// Stop the I/O thread and wait for it to finish.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for IoThread {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::GuestAddress;

    /// The first failure is the one that explains the run. The queue may
    /// fail again in the same way before the vCPU is out of `KVM_RUN`,
    /// and those later failures must not overwrite it.
    #[test]
    fn only_the_first_failure_is_kept() {
        let fatal = FatalIoError::for_this_thread();
        assert!(!fatal.is_set());
        assert!(fatal.message().is_none());

        fatal.record("the host could not read device 0's virtqueue".to_string());
        fatal.record("a second, later failure".to_string());

        assert!(fatal.is_set());
        assert_eq!(
            fatal.message().as_deref(),
            Some("the host could not read device 0's virtqueue")
        );
    }

    /// The kick repeats only until the run loop has read the failure.
    /// After that the vCPU is out of `KVM_RUN` and the message is in
    /// hand, and a kick still arriving would only interrupt whatever
    /// that thread does next.
    #[test]
    fn reading_the_failure_stops_the_kick() {
        let fatal = FatalIoError::for_this_thread();
        assert!(
            !fatal.needs_kick(),
            "a kick is wanted with nothing recorded"
        );
        assert!(fatal.observe().is_none());
        assert!(
            !fatal.needs_kick(),
            "observing nothing must not stop a later failure being kicked"
        );

        fatal.record("the host could not read the virtqueue".to_string());
        assert!(fatal.needs_kick(), "a recorded failure is not being kicked");

        assert_eq!(
            fatal.observe().as_deref(),
            Some("the host could not read the virtqueue")
        );
        assert!(
            !fatal.needs_kick(),
            "the kick carries on after the run loop has read the failure"
        );
    }

    /// Recording a failure must take the recorded thread out of the
    /// syscall it is blocked in -- which for the real vCPU thread is
    /// `KVM_RUN`, and here is a `poll` with nothing to report.
    ///
    /// Without the kick the guest spins on a request that will never
    /// complete and the run hangs, which is the whole of issue #932, so
    /// this asserts the interruption rather than only the bookkeeping.
    /// The wait is bounded so a kick that stops working fails the test
    /// instead of hanging the suite.
    ///
    /// The recorder keeps kicking until the failure is observed, as the
    /// I/O loop does: a signal that lands before this thread is in
    /// `poll` is lost, and a loaded CI host can take longer than any
    /// fixed delay to get it there. One kick would make the test blame a
    /// working mechanism for the scheduler's latency.
    #[test]
    fn recording_a_failure_interrupts_the_waiting_thread() {
        let fatal = Arc::new(FatalIoError::for_this_thread());
        assert!(
            fatal.kick_armed,
            "the kick signal has no handler, so sending it would kill the \
             process rather than end a wait"
        );

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2 is given a pointer to two writable ints and a flag
        // word. O_CLOEXEC rather than a plain pipe because the suite forks
        // fetchers from other threads of this process, and a descriptor
        // without it lands in a child that is asserted to hold five.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);

        let recorder = {
            let fatal = Arc::clone(&fatal);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(50));
                fatal.record("the host could not read the virtqueue".to_string());
                // Bounded by the poll's own timeout, so a test thread
                // that never observes cannot keep this one alive.
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                while fatal.needs_kick() && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(10));
                    fatal.kick();
                }
            })
        };

        // Nothing is ever written to the pipe, so this poll can only end
        // by being interrupted or by timing out.
        let mut pollfd = libc::pollfd {
            fd: fds[0],
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd, count 1, millisecond timeout.
        let polled = unsafe { libc::poll(&mut pollfd, 1, 2_000) };
        let errno = std::io::Error::last_os_error();

        // What the run loop does once it is out of KVM_RUN, and what
        // stops the recorder kicking.
        let observed = fatal.observe();
        recorder.join().expect("recording thread panicked");
        // SAFETY: both ends were opened by the pipe call above and are
        // closed exactly once here.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }

        assert_eq!(
            polled, -1,
            "the wait ended with {polled} rather than being interrupted: a \
             kick that no longer interrupts the vCPU leaves the guest \
             spinning on a request that will never complete"
        );
        assert_eq!(
            errno.kind(),
            std::io::ErrorKind::Interrupted,
            "the wait failed with {errno} rather than EINTR"
        );
        assert_eq!(
            observed.as_deref(),
            Some("the host could not read the virtqueue")
        );
    }

    /// An I/O thread that stops while the run still needs it fails the
    /// run, rather than leaving the guest waiting on a request nothing
    /// will complete (issue #1163).
    #[test]
    fn a_thread_lost_while_the_run_needs_it_is_recorded() {
        let running = AtomicBool::new(true);
        let fatal = FatalIoError::for_this_thread();

        record_lost_io_thread(&running, &fatal, false);

        assert_eq!(
            fatal.message().as_deref(),
            Some("the host's I/O thread stopped before the run ended"),
            "a thread that returned while the run was still going recorded nothing, \
             so run_guest never learns why the guest is waiting"
        );
    }

    /// A panic unwinds past every exit the loop records at, so the
    /// backstop has to report it whatever the running flag says: by the
    /// time it is read the run may already be tearing down.
    #[test]
    fn a_panicking_thread_is_recorded_whether_or_not_the_run_is_over() {
        for running_flag in [true, false] {
            let running = AtomicBool::new(running_flag);
            let fatal = FatalIoError::for_this_thread();

            record_lost_io_thread(&running, &fatal, true);

            assert_eq!(
                fatal.message().as_deref(),
                Some("the host's I/O thread panicked while serving the guest's requests"),
                "a panicking I/O thread recorded nothing with running={running_flag}"
            );
        }
    }

    /// The ordinary end of a run: `stop` clears the flag and then joins,
    /// so a thread returning after that has done exactly what was asked
    /// and must not fail the run.
    #[test]
    fn a_thread_that_stopped_on_request_is_not_a_failure() {
        let running = AtomicBool::new(false);
        let fatal = FatalIoError::for_this_thread();

        record_lost_io_thread(&running, &fatal, false);

        assert!(
            !fatal.is_set(),
            "stopping the I/O thread at the end of a run failed the run: {:?}",
            fatal.message()
        );
    }

    /// The loop's own exits name what went wrong, and the backstop must
    /// not paper over one with its generic sentence. Composed of two
    /// rules rather than guarded here: `record` keeps the first message
    /// (`only_the_first_failure_is_kept`), and this asserts that the
    /// composition holds, so a change to either is caught.
    #[test]
    fn the_backstop_does_not_overwrite_the_loops_own_failure() {
        let running = AtomicBool::new(true);
        let fatal = FatalIoError::for_this_thread();
        fatal.record("the host could not read device 0's virtqueue: bad descriptor".to_string());

        record_lost_io_thread(&running, &fatal, true);

        assert_eq!(
            fatal.message().as_deref(),
            Some("the host could not read device 0's virtqueue: bad descriptor"),
            "the backstop replaced the specific reason with its own"
        );
    }

    /// Wait for the I/O thread to report, bounded so a regression fails
    /// here instead of hanging the suite. The two threads are not
    /// ordered by anything but this.
    fn wait_for_failure(thread: &IoThread) -> Option<String> {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(failure) = thread.fatal_error() {
                return Some(failure);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn test_guest_memory() -> Arc<GuestMemoryMmap> {
        Arc::new(
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)])
                .expect("guest memory for the test"),
        )
    }

    /// A device whose lock a panic has poisoned, over a real file.
    ///
    /// The I/O loop reached this through `if let Ok(..)`, so the request
    /// the guest is waiting on was dropped and nothing said so.
    #[test]
    fn a_poisoned_device_lock_fails_the_run() {
        let file = tempfile::NamedTempFile::new().expect("a backing file for the test");
        let backing = crate::backing::BackingStore::open(file.path(), true, None, false)
            .expect("the backing store opens");
        let mmio = 0xd000_0000;
        let device = Arc::new(Mutex::new(VirtioBlockDevice::new(
            backing,
            0,
            512,
            true,
            mmio,
            mmio + 0x100,
        )));

        // The only way to poison a Mutex is to panic holding it. The
        // panic hook prints as it unwinds; that output is this test
        // arranging its fixture, not a failure.
        let poisoner = Arc::clone(&device);
        let _ = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let _held = poisoner.lock().expect("the lock is not poisoned yet");
            panic!("poisoning the device lock on purpose");
        }));
        assert!(
            device.lock().is_err(),
            "the fixture did not poison the lock, so this proves nothing"
        );

        let ioevent = IoEvent::new(mmio).expect("an eventfd for the test");
        let fd = ioevent.as_raw_fd();
        let mut thread = IoThread::new(
            vec![IoDevice {
                role: DeviceRole::Input,
                device,
                ioevent,
            }],
            test_guest_memory(),
            Arc::new(Mutex::new(VmmStats::new())),
        );

        // Signal the eventfd by hand: registering it needs a VM, and
        // what is under test is the loop's reaction to a notification,
        // not how the notification arrived.
        let one: u64 = 1;
        // SAFETY: `fd` is the eventfd's own descriptor, open for as long
        // as the thread holds the `IoDevice`, and the buffer is the
        // eight bytes an eventfd write takes.
        let written = unsafe { libc::write(fd, std::ptr::addr_of!(one).cast(), 8) };
        assert_eq!(written, 8, "could not signal the eventfd");

        let failure = wait_for_failure(&thread);
        thread.stop();

        let failure = failure.unwrap_or_else(|| {
            panic!("a device whose lock was poisoned dropped the guest's request in silence")
        });
        assert!(
            failure.contains("poisoned"),
            "the recorded failure does not name the poisoned lock: {failure}"
        );
    }

    /// End to end over the real thread: the no-device exit used to print
    /// to stderr and return, which fails nothing. `fatal_error` is what
    /// `run_guest` reads after every vCPU exit.
    #[test]
    fn an_io_thread_with_no_devices_fails_the_run() {
        let mut thread = IoThread::new(
            Vec::new(),
            test_guest_memory(),
            Arc::new(Mutex::new(VmmStats::new())),
        );

        let failure = wait_for_failure(&thread);
        thread.stop();

        assert_eq!(
            failure.as_deref(),
            Some("the host's I/O thread was started with no devices"),
            "an I/O thread with nothing to poll did not fail the run"
        );
    }
}

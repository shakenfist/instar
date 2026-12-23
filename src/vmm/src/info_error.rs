//! Why a sandboxed `info` run produced no description, as two kinds.
//!
//! Its own module because `main.rs` is 32,000 lines and the source-size
//! ratchet is right to resist that growing: nothing here needs to be
//! near the VM bring-up it classifies.

/// Why a sandboxed `info` run produced no description.
///
/// The two are not interchangeable to a caller that fails soft. A
/// reporting chain walk ends its listing at a differencing parent the
/// guest ran on and could not describe, because that is a dead end in
/// the image rather than a reason to fail a command that reports and
/// refuses nothing. The same walk must *not* end quietly because
/// instar could not start a guest at all: `/dev/kvm` gone, a guest
/// binary missing, a `KVM_SET_SREGS` the kernel refused. Those are the
/// command failing, and a short chain and an exit 0 misreport them as
/// the chain's shape (issue #982).
///
/// `Display` is the inner error's own text in both cases, so the
/// callers that wrap this in a sentence of their own read exactly as
/// they did before the split.
#[derive(Debug)]
pub(crate) enum InfoOperationError {
    /// The failure is instar's own -- the sandbox could not start, or
    /// stopped serving the guest -- so it says nothing about the image.
    SandboxUnavailable(Box<dyn std::error::Error>),
    /// The guest ran, or the image could not even be opened to run it
    /// on, and no description came back.
    ImageNotDescribed(Box<dyn std::error::Error>),
}

impl InfoOperationError {
    /// Whether this is the sandbox rather than the image, and so must
    /// propagate past a fail-soft arm.
    pub(crate) fn is_sandbox_failure(&self) -> bool {
        matches!(self, Self::SandboxUnavailable(_))
    }
}

impl std::fmt::Display for InfoOperationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SandboxUnavailable(e) | Self::ImageNotDescribed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for InfoOperationError {}

/// Classify a failure on the way out of the info operation.
///
/// One method per variant, so each `?` in a function that is most of a
/// VM bring-up says which kind of failure it is at the point it is
/// raised. Reading the classification off the error type instead would
/// mean deciding it from a `Box<dyn Error>` after the fact, which is
/// exactly the distinction that does not survive boxing.
pub(crate) trait ClassifyInfoFailure<T> {
    /// instar could not run the guest.
    fn sandbox(self) -> Result<T, InfoOperationError>;
    /// The guest could not describe the image.
    fn not_described(self) -> Result<T, InfoOperationError>;
}

impl<T, E: Into<Box<dyn std::error::Error>>> ClassifyInfoFailure<T> for Result<T, E> {
    fn sandbox(self) -> Result<T, InfoOperationError> {
        self.map_err(|e| InfoOperationError::SandboxUnavailable(e.into()))
    }

    fn not_described(self) -> Result<T, InfoOperationError> {
        self.map_err(|e| InfoOperationError::ImageNotDescribed(e.into()))
    }
}

#[cfg(test)]
mod tests {
    //! Which failures a reporting chain walk is allowed to swallow.
    //!
    //! The walk's fail-soft arm asks one question of the error it got --
    //! `is_sandbox_failure` -- and ends the listing with exit 0 when the
    //! answer is no. These pin the two classifications and the text,
    //! which the callers that wrap this error in a sentence of their own
    //! depend on being the inner error's and nothing more.
    //!
    //! The arm itself has no test here, or anywhere: reaching it needs a
    //! sandbox failure that arrives *between* the child's info run and
    //! the parent's, and nothing in the suite can arrange one -- the
    //! guest binaries, `/dev/kvm` and the register setup are the same
    //! for both runs, so a failure in any of them fails the first.
    use super::*;

    #[test]
    fn a_sandbox_failure_is_not_a_dead_end_in_the_image() {
        let error: Result<(), &str> = Err("/dev/kvm: No such file or directory");
        let classified = error.sandbox().expect_err("the error was classified away");

        assert!(
            classified.is_sandbox_failure(),
            "a sandbox that could not start read as an image dead end, so a chain \
             listing would end at the child and exit 0"
        );
    }

    #[test]
    fn an_undescribed_image_is_a_dead_end() {
        let error: Result<(), &str> = Err("No info result received from guest");
        let classified = error
            .not_described()
            .expect_err("the error was classified away");

        assert!(
            !classified.is_sandbox_failure(),
            "an image the guest could not describe read as instar being broken, so a \
             chain listing would fail a command that reports and refuses nothing"
        );
    }

    /// Both callers outside the chain walk wrap this in `format!`, so a
    /// variant name or a prefix leaking into the text would change the
    /// message every `commit` pre-check and remote probe prints.
    #[test]
    fn the_text_is_the_inner_errors_and_nothing_else() {
        let reason = "VM entry failed: reason=0x8, cpu=0";
        let sandbox: Result<(), &str> = Err(reason);
        let image: Result<(), &str> = Err(reason);

        assert_eq!(sandbox.sandbox().unwrap_err().to_string(), reason);
        assert_eq!(image.not_described().unwrap_err().to_string(), reason);
    }
}

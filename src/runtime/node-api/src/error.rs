use std::borrow::Cow;

/// Failure returned by the data-plane adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceError {
    /// The bounded admission queue cannot accept more work.
    QueueFull {
        /// Suggested client retry delay.
        retry_after_seconds: u64,
    },
    /// The requested operation cannot currently be served.
    Unavailable(Cow<'static, str>),
    /// A request conflicts with already accepted data.
    Conflict(Cow<'static, str>),
    /// The service rejected malformed or semantically invalid input.
    Invalid(Cow<'static, str>),
    /// An internal failure without sensitive diagnostic details.
    Internal,
}

impl ServiceError {
    #[must_use]
    pub const fn unavailable(message: &'static str) -> Self {
        Self::Unavailable(Cow::Borrowed(message))
    }

    #[must_use]
    pub const fn conflict(message: &'static str) -> Self {
        Self::Conflict(Cow::Borrowed(message))
    }

    #[must_use]
    pub const fn invalid(message: &'static str) -> Self {
        Self::Invalid(Cow::Borrowed(message))
    }
}

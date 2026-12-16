use std::fmt;
use std::io;

/// Redacts common bearer tokens, API tokens (`aiag_...`), cookie headers, CSRF tokens,
/// observe tickets, and query-like secret values from diagnostic/error strings so secrets
/// never leak into logs or UI labels.
pub fn redact_secret_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next_hit = [
            lower
                .find("bearer ")
                .map(|i| (i, 7usize, "Bearer <REDACTED>")),
            lower.find("aiag_").map(|i| (i, 5usize, "aiag_<REDACTED>")),
            lower
                .find("set-cookie:")
                .map(|i| (i, 11usize, "Set-Cookie: <REDACTED>")),
            lower
                .find("cookie:")
                .map(|i| (i, 7usize, "Cookie: <REDACTED>")),
            lower
                .find("aiagent_session=")
                .map(|i| (i, 16usize, "aiagent_session=<REDACTED>")),
            lower
                .find("x-csrf-token:")
                .map(|i| (i, 13usize, "X-CSRF-Token: <REDACTED>")),
            lower
                .find("x-observe-ticket:")
                .map(|i| (i, 17usize, "X-Observe-Ticket: <REDACTED>")),
            lower
                .find("observe-ticket.")
                .map(|i| (i, 15usize, "observe-ticket.<REDACTED>")),
            lower
                .find("csrftoken=")
                .map(|i| (i, 10usize, "csrfToken=<REDACTED>")),
            lower
                .find("authorization:")
                .map(|i| (i, 14usize, "Authorization: <REDACTED>")),
            lower
                .find("token=")
                .map(|i| (i, 6usize, "token=<REDACTED>")),
            lower
                .find("secret=")
                .map(|i| (i, 7usize, "secret=<REDACTED>")),
            lower
                .find("password=")
                .map(|i| (i, 9usize, "password=<REDACTED>")),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|(idx, _, _)| *idx);

        let Some((idx, prefix_len, replacement)) = next_hit else {
            out.push_str(rest);
            break;
        };

        out.push_str(&rest[..idx]);
        out.push_str(replacement);

        let after_prefix = &rest[idx + prefix_len..];
        let trimmed = after_prefix.trim_start_matches([' ', '\t']);
        let tok_len = trimmed
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ';' | ',' | '"' | '\'' | ')' | '&' | '#')
            })
            .unwrap_or(trimmed.len());
        let consumed = (after_prefix.len() - trimmed.len()) + tok_len;
        rest = &after_prefix[consumed..];
    }

    out
}

#[derive(Clone, PartialEq, Eq)]
pub enum TransportError {
    InvalidOrigin(String),
    InvalidPathSegment(String),
    Io(String),
    Protocol(String),
    TlsError(String),
    CrossOriginRedirect {
        from_origin: String,
        to_origin: String,
    },
    HttpStatus {
        status: u16,
        code: Option<String>,
        message: String,
    },
    /// Returned when a side-effectful write or approval request times out or disconnects
    /// after dispatch so the server outcome is unknown. Callers MUST NOT blindly retry
    /// without reconciling state or reusing the same `Idempotency-Key`.
    OutcomeUnknown {
        operation: String,
        idempotency_key: Option<String>,
        message: String,
    },
    CursorExpired410 {
        last_event_id: Option<String>,
        message: String,
    },
    Parse(String),
    ResponseTooLarge {
        limit_bytes: usize,
    },
    SseFrameError(String),
    RevocationFence {
        observed: u64,
        current: u64,
    },
    QueueOverflow {
        capacity: usize,
    },
    SecretStoreError(String),
    /// Returned on HTTP 409 Conflict for optimistic-concurrency revisions (goals, schedules, campaigns)
    /// so controllers/UI can trigger an automatic refetch of the latest server state.
    RevisionConflict {
        resource: String,
        resource_id: String,
        expected_revision: Option<u64>,
        message: String,
    },
    ObserveFrameError(String),
}

impl TransportError {
    pub fn io(err: io::Error) -> Self {
        Self::Io(redact_secret_text(&err.to_string()))
    }

    /// Returns `true` when an HTTP 403 error code represents a permission/feature denial
    /// rather than a revoked or expired authentication session.
    pub fn is_non_revoking_forbidden_code(code: Option<&str>) -> bool {
        matches!(
            code,
            Some(
                "WASM_DISABLED_WAVE5"
                    | "ROLE_FORBIDDEN"
                    | "INSUFFICIENT_ROLE"
                    | "PERMISSION_DENIED"
                    | "FORBIDDEN_ROLE"
                    | "FEATURE_DISABLED"
            )
        )
    }

    /// Canonical contract distinguishing true session revocation/expiration (401 or revoking 403)
    /// from non-revoking authorization/feature denials (e.g. `ROLE_FORBIDDEN`, `WASM_DISABLED_WAVE5`).
    pub fn is_session_revocation(&self) -> bool {
        match self {
            Self::HttpStatus { status: 401, .. } => true,
            Self::HttpStatus {
                status: 403, code, ..
            } => !Self::is_non_revoking_forbidden_code(code.as_deref()),
            _ => false,
        }
    }

    pub fn is_auth_failure(&self) -> bool {
        self.is_session_revocation()
    }

    pub fn is_outcome_unknown(&self) -> bool {
        matches!(self, Self::OutcomeUnknown { .. })
    }

    pub fn is_revision_conflict(&self) -> bool {
        matches!(self, Self::RevisionConflict { .. })
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOrigin(msg) => f
                .debug_tuple("InvalidOrigin")
                .field(&redact_secret_text(msg))
                .finish(),
            Self::InvalidPathSegment(msg) => f
                .debug_tuple("InvalidPathSegment")
                .field(&redact_secret_text(msg))
                .finish(),
            Self::Io(msg) => f.debug_tuple("Io").field(&redact_secret_text(msg)).finish(),
            Self::Protocol(msg) => f
                .debug_tuple("Protocol")
                .field(&redact_secret_text(msg))
                .finish(),
            Self::TlsError(msg) => f
                .debug_tuple("TlsError")
                .field(&redact_secret_text(msg))
                .finish(),
            Self::CrossOriginRedirect {
                from_origin,
                to_origin,
            } => f
                .debug_struct("CrossOriginRedirect")
                .field("from_origin", &redact_secret_text(from_origin))
                .field("to_origin", &redact_secret_text(to_origin))
                .finish(),
            Self::HttpStatus {
                status,
                code,
                message,
            } => f
                .debug_struct("HttpStatus")
                .field("status", status)
                .field("code", code)
                .field("message", &redact_secret_text(message))
                .finish(),
            Self::OutcomeUnknown {
                operation,
                idempotency_key,
                message,
            } => f
                .debug_struct("OutcomeUnknown")
                .field("operation", operation)
                .field("idempotency_key", idempotency_key)
                .field("message", &redact_secret_text(message))
                .finish(),
            Self::CursorExpired410 {
                last_event_id,
                message,
            } => f
                .debug_struct("CursorExpired410")
                .field("last_event_id", last_event_id)
                .field("message", &redact_secret_text(message))
                .finish(),
            Self::Parse(msg) => f
                .debug_tuple("Parse")
                .field(&redact_secret_text(msg))
                .finish(),
            Self::ResponseTooLarge { limit_bytes } => f
                .debug_struct("ResponseTooLarge")
                .field("limit_bytes", limit_bytes)
                .finish(),
            Self::SseFrameError(msg) => f
                .debug_tuple("SseFrameError")
                .field(&redact_secret_text(msg))
                .finish(),
            Self::RevocationFence { observed, current } => f
                .debug_struct("RevocationFence")
                .field("observed", observed)
                .field("current", current)
                .finish(),
            Self::QueueOverflow { capacity } => f
                .debug_struct("QueueOverflow")
                .field("capacity", capacity)
                .finish(),
            Self::SecretStoreError(msg) => f
                .debug_tuple("SecretStoreError")
                .field(&redact_secret_text(msg))
                .finish(),
            Self::RevisionConflict {
                resource,
                resource_id,
                expected_revision,
                message,
            } => f
                .debug_struct("RevisionConflict")
                .field("resource", resource)
                .field("resource_id", resource_id)
                .field("expected_revision", expected_revision)
                .field("message", &redact_secret_text(message))
                .finish(),
            Self::ObserveFrameError(msg) => f
                .debug_tuple("ObserveFrameError")
                .field(&redact_secret_text(msg))
                .finish(),
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOrigin(msg) => write!(f, "invalid origin: {}", redact_secret_text(msg)),
            Self::InvalidPathSegment(msg) => {
                write!(f, "invalid path segment: {}", redact_secret_text(msg))
            }
            Self::Io(msg) => write!(f, "transport I/O error: {}", redact_secret_text(msg)),
            Self::Protocol(msg) => write!(f, "HTTP protocol error: {}", redact_secret_text(msg)),
            Self::TlsError(msg) => write!(f, "TLS error: {}", redact_secret_text(msg)),
            Self::CrossOriginRedirect {
                from_origin,
                to_origin,
            } => write!(
                f,
                "blocked cross-origin redirect from {} to {}",
                redact_secret_text(from_origin),
                redact_secret_text(to_origin)
            ),
            Self::HttpStatus {
                status,
                code,
                message,
            } => match code {
                Some(c) => write!(f, "HTTP {status} ({c}): {}", redact_secret_text(message)),
                None => write!(f, "HTTP {status}: {}", redact_secret_text(message)),
            },
            Self::OutcomeUnknown {
                operation,
                idempotency_key,
                message,
            } => match idempotency_key {
                Some(k) => write!(
                    f,
                    "outcome unknown for {operation} (idempotency_key={k}): {}",
                    redact_secret_text(message)
                ),
                None => write!(
                    f,
                    "outcome unknown for {operation}: {}",
                    redact_secret_text(message)
                ),
            },
            Self::CursorExpired410 {
                last_event_id,
                message,
            } => write!(
                f,
                "SSE cursor expired (410 Gone, last_event_id={last_event_id:?}): {}",
                redact_secret_text(message)
            ),
            Self::Parse(msg) => write!(f, "response parse error: {}", redact_secret_text(msg)),
            Self::ResponseTooLarge { limit_bytes } => {
                write!(f, "response exceeded limit of {limit_bytes} bytes")
            }
            Self::SseFrameError(msg) => {
                write!(f, "SSE frame error: {}", redact_secret_text(msg))
            }
            Self::RevocationFence { observed, current } => write!(
                f,
                "revocation epoch fence rejected stale epoch {observed} (< {current})"
            ),
            Self::QueueOverflow { capacity } => {
                write!(f, "SSE coalescing queue full (capacity {capacity})")
            }
            Self::SecretStoreError(msg) => {
                write!(f, "secret store error: {}", redact_secret_text(msg))
            }
            Self::RevisionConflict {
                resource,
                resource_id,
                expected_revision,
                message,
            } => match expected_revision {
                Some(rev) => write!(
                    f,
                    "revision conflict on {resource} {resource_id} (expected {rev}): {}",
                    redact_secret_text(message)
                ),
                None => write!(
                    f,
                    "revision conflict on {resource} {resource_id}: {}",
                    redact_secret_text(message)
                ),
            },
            Self::ObserveFrameError(msg) => {
                write!(f, "observe frame error: {}", redact_secret_text(msg))
            }
        }
    }
}

impl std::error::Error for TransportError {}

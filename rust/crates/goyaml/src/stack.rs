//! How deep this port may recurse. Go grows a goroutine's stack (up to 1 GB), so goccy/go-yaml
//! has no nesting limit: deep enough input only fails with Go's fatal `stack overflow`. This
//! port recurses on the thread's stack (the front door's command thread has 1 GiB, as Go's
//! goroutines may grow to 1 GB), checks the thread's real bounds (`gostack`) at each level,
//! and reports Go's stack overflow (D7: first line, exit 2) where the stack is used up.

use schema_rs::Error;

/// Stack one nesting level of the decoder, formatter or parser takes at most (debug build,
/// with room for the leaf work after the last check).
const PER_LEVEL: usize = 64 << 10;

/// Stack one document of a stream takes in `create_document_tokens` (at most, debug build).
const PER_DOCUMENT: usize = 4 << 10;

/// Whether recursing one level deeper would exceed this thread's stack.
pub(crate) fn too_deep() -> bool {
    !gostack::has_room(PER_LEVEL)
}

/// Whether a stream of `docs` documents fits (`create_document_tokens` recurses once per
/// document).
pub(crate) fn too_many_documents(docs: usize) -> bool {
    !gostack::has_room(docs.saturating_mul(PER_DOCUMENT))
}

/// Go's fatal `stack overflow`, recorded with `godiag::crash`.
pub(crate) fn overflow() -> Error {
    Error::Unsupported(godiag::crash::stack_overflow())
}

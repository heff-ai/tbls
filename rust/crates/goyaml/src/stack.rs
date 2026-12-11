//! How deep this port may recurse. Go grows a goroutine's stack (up to 1 GB), so goccy/go-yaml
//! has no nesting limit; this port recurses on the thread's stack. By default it keeps the
//! limits a 2 MiB thread holds; a caller running on a thread with a large stack calls
//! [`set_stack_budget`] at the top of that thread, and nesting is then limited only by that
//! stack.

use std::cell::Cell;

/// Stack kept free below the deepest checked frame (one nesting level of the decoder,
/// formatter or parser takes far less in a debug build).
const MARGIN: usize = 256 << 10;

/// Stack one document of a stream takes in `create_document_tokens` (at most, debug build).
const PER_DOCUMENT: usize = 4 << 10;

thread_local! {
    /// The lowest stack position this thread may reach, and the budget it was set with.
    static LIMIT: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

/// The address of a local of this frame: how deep the stack is (it grows down on every
/// supported target).
#[inline(never)]
fn position() -> usize {
    let marker = 0u8;
    std::hint::black_box(std::ptr::addr_of!(marker)) as usize
}

/// Declare that this thread has `bytes` of stack below the caller's frame.
pub fn set_stack_budget(bytes: usize) {
    let limit = position().saturating_sub(bytes).saturating_add(MARGIN);
    LIMIT.with(|l| l.set(Some((limit, bytes))));
}

/// Whether recursing one level deeper (now at `depth`) would exceed the stack: past
/// `default_max` levels without a budget, past the budget's lowest position with one.
pub(crate) fn too_deep(depth: usize, default_max: usize) -> bool {
    match LIMIT.with(Cell::get) {
        None => depth > default_max,
        Some((limit, _)) => position() < limit,
    }
}

/// Whether a stream of `docs` documents fits (`create_document_tokens` recurses once per
/// document).
pub(crate) fn too_many_documents(docs: usize, default_max: usize) -> bool {
    match LIMIT.with(Cell::get) {
        None => docs > default_max,
        Some((_, bytes)) => docs.saturating_mul(PER_DOCUMENT) > bytes.saturating_sub(MARGIN),
    }
}

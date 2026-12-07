package dev.ferrox.client.data

/** Best-effort work whose failure is ignored by design (close and cleanup sends). */
internal inline fun bestEffort(block: () -> Unit) {
    try {
        block()
    } catch (_: Throwable) {
    }
}

package com.noleak.noleak.vault

data class KdfProfile(val bytes: Int, val passes: Int) {
    val description get() = "${bytes / (1024 * 1024)} MiB, $passes passes"
}

data class UnlockSession(val path: String, val generation: Long, val mutation: Long)

data class KdfPlan(val baseline: KdfProfile, val stronger: KdfProfile? = null) {
    // Manual choices ignore timing, never the device ceiling or either stored cost.
    fun choices(deviceBytes: Int): List<KdfProfile> =
        listOf(64, 128, 256).flatMap { mib ->
            (3..12).map { KdfProfile(mib * 1024 * 1024, it) }
        }.filter {
            it.bytes in baseline.bytes..deviceBytes && it.passes >= baseline.passes && it != baseline
        }.sortedByDescending { it == stronger }

    companion object {
        // Values above four passes are manual only.
        // A conservative latency estimate, not a guarantee. The unlock sample
        // includes verification and I/O. Never benchmark unauthenticated headers.
        fun recommend(current: KdfProfile, deviceBytes: Int, elapsedMs: Long): KdfPlan {
            val keep = KdfPlan(current)
            if (current.passes !in 3..4 || current.bytes > deviceBytes ||
                current.bytes <= 0 || elapsedMs !in 1L..1000L) return keep
            for (mib in listOf(256, 128, 64)) {
                val bytes = mib * 1024 * 1024
                if (bytes !in current.bytes..deviceBytes) continue
                for (passes in 4 downTo current.passes) {
                    if (bytes == current.bytes && passes == current.passes) continue
                    if (elapsedMs * bytes * passes <= 1000L * current.bytes * current.passes) {
                        return KdfPlan(current, KdfProfile(bytes, passes))
                    }
                }
            }
            return keep
        }
    }
}

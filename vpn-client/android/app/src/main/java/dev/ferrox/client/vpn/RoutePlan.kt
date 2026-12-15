package dev.ferrox.client.vpn

import java.math.BigInteger
import java.net.InetAddress

internal data class RouteCidr(val address: String, val prefix: Int)

internal object RoutePlan {
    fun included(exclude: List<String>, ipv6: Boolean = true): List<RouteCidr> {
        val families = if (ipv6) listOf(32, 128) else listOf(32)
        val routes = mutableListOf<RouteCidr>()
        for (bits in families) {
            val blocked = exclude.mapNotNull { parse(it, bits) }
            val kept = mutableListOf<Range>()
            subtract(Range(BigInteger.ZERO, 0, bits), blocked, kept)
            routes += kept.map(::render)
        }
        return routes
    }

    private data class Range(val network: BigInteger, val prefix: Int, val bits: Int)

    private fun parse(text: String, bits: Int): Range? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        val addressText = trimmed.substringBefore('/').trim()
        val prefix = if ('/' in trimmed) {
            trimmed.substringAfter('/').trim().toIntOrNull() ?: return null
        } else {
            bits
        }
        if (prefix !in 0..bits) return null
        val address = literal(addressText, bits) ?: return null
        val value = BigInteger(1, address.address)
        val network = if (prefix == 0) {
            BigInteger.ZERO
        } else {
            value.shiftRight(bits - prefix).shiftLeft(bits - prefix)
        }
        return Range(network, prefix, bits)
    }

    private fun literal(text: String, bits: Int): InetAddress? {
        if (bits == 32) {
            val parts = text.split('.')
            if (parts.size != 4) return null
            for (part in parts) {
                val value = part.toIntOrNull() ?: return null
                if (value !in 0..255) return null
            }
        } else if (':' !in text) {
            return null
        }
        return runCatching { InetAddress.getByName(text) }.getOrNull()
            ?.takeIf { it.address.size * 8 == bits }
    }

    private fun subtract(range: Range, blocked: List<Range>, out: MutableList<Range>) {
        if (blocked.any { contains(it, range) }) return
        if (blocked.none { overlaps(it, range) }) {
            out += range
            return
        }
        if (range.prefix >= range.bits) return
        val prefix = range.prefix + 1
        val half = BigInteger.ONE.shiftLeft(range.bits - prefix)
        subtract(Range(range.network, prefix, range.bits), blocked, out)
        subtract(Range(range.network.add(half), prefix, range.bits), blocked, out)
    }

    private fun contains(outer: Range, inner: Range): Boolean {
        if (outer.bits != inner.bits || outer.prefix > inner.prefix) return false
        val shift = inner.bits - outer.prefix
        return outer.network == inner.network.shiftRight(shift).shiftLeft(shift)
    }

    private fun overlaps(first: Range, second: Range): Boolean =
        contains(first, second) || contains(second, first)

    private fun render(range: Range): RouteCidr {
        val size = range.bits / 8
        val raw = range.network.toByteArray()
        val source = if (raw.size > size) raw.copyOfRange(raw.size - size, raw.size) else raw
        val bytes = ByteArray(size)
        System.arraycopy(source, 0, bytes, size - source.size, source.size)
        val host = InetAddress.getByAddress(bytes).hostAddress.orEmpty()
        return RouteCidr(host, range.prefix)
    }
}

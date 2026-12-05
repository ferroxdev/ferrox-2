package dev.ferrox.client.data

import dev.ferrox.client.model.FoxyAccount
import dev.ferrox.client.model.LaneKind
import dev.ferrox.client.model.LaneSettings
import java.io.File
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

data class FoxyImport(
    val account: FoxyAccount,
    val lane: LaneSettings?,
    val token: String?,
)

object Foxy {
    private const val MAX_TOKEN_BYTES = 1_048_576L

    fun credentialsFile(store: StoreRepository): File = File(store.laneDir, "credentials")

    fun tokenFile(store: StoreRepository): File? =
        File(store.laneDir, "foxy-token.json").takeIf { it.isFile }

    fun readAccount(store: StoreRepository): FoxyAccount? {
        val file = credentialsFile(store)
        val text = store.readPrivate(file)
        if (text == null) {
            val email = emailFromToken(store) ?: return null
            return FoxyAccount(email, "")
        }
        var email = ""
        var password = ""
        for (line in text.lineSequence()) {
            if (line.startsWith("FOXY_EMAIL=")) email = unquote(line.substringAfter('='))
            else if (line.startsWith("FOXY_PASS=")) password = unquote(line.substringAfter('='))
        }
        if (email.isEmpty()) email = emailFromToken(store) ?: return null
        return FoxyAccount(email, password)
    }

    fun saveAccount(store: StoreRepository, email: String, password: String) {
        saveAccount(store, FoxyAccount(email, password), null)
    }

    fun saveAccount(store: StoreRepository, account: FoxyAccount, token: String?) {
        if (account.email.isBlank() && token.isNullOrBlank()) {
            throw IllegalArgumentException("a Foxy account needs an email")
        }
        if (account.password.isEmpty() && token.isNullOrBlank()) {
            throw IllegalArgumentException("a Foxy account needs a password or a token")
        }
        if (account.email.contains('\n') || account.email.contains('\r') ||
            account.password.contains('\n') || account.password.contains('\r')
        ) {
            throw IllegalArgumentException("a Foxy account cannot contain a newline")
        }
        val body = "FOXY_EMAIL=${quote(account.email)}\nFOXY_PASS=${quote(account.password)}\n"
        store.writePrivate(credentialsFile(store), body)
        val tokenFile = tokenFile(store) ?: File(store.laneDir, "foxy-token.json")
        if (token.isNullOrBlank()) {
            tokenFile.delete()
        } else {
            store.writePrivate(tokenFile, token)
        }
    }

    fun parseAccount(text: String, tokenRoot: File? = null): FoxyImport? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
            val value = runCatching { Json.parseToJsonElement(trimmed) as? JsonObject }
                .getOrNull() ?: return null
            val settings = foxySettings(value)
            if (settings != null) return parseFoxySettings(settings, tokenRoot)
            return foxyGrant(trimmed, value)
        }
        if (trimmed.startsWith("foxy://")) return parseFoxyUrl(trimmed.removePrefix("foxy://"))
        if (trimmed.contains("FOXY_EMAIL=") || trimmed.contains("FOXY_PASS=")) {
            return parseCredentials(trimmed)
        }
        return null
    }

    fun clear(store: StoreRepository) {
        credentialsFile(store).delete()
        tokenFile(store)?.delete()
    }

    fun email(store: StoreRepository): String =
        readAccount(store)?.email ?: emailFromToken(store) ?: ""

    private fun foxySettings(value: JsonObject): JsonObject? {
        fun isFoxy(objectValue: JsonObject): Boolean =
            objectValue.text("protocol") == "foxy" || objectValue.text("type") == "foxy"
        if (isFoxy(value)) return value.obj("settings") ?: value
        val outbound = (value["outbounds"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }
            ?.firstOrNull { isFoxy(it) }
        if (outbound != null) return outbound.obj("settings") ?: outbound
        if (!value.text("email").isNullOrEmpty() &&
            (!value.text("password").isNullOrEmpty() || !value.text("tokenFile").isNullOrEmpty())
        ) {
            return value
        }
        return value.obj("foxy")
    }

    private fun parseFoxySettings(settings: JsonObject, tokenRoot: File?): FoxyImport {
        var email = settings.text("email").orEmpty()
        val password = settings.text("password").orEmpty()
        val token = settings.text("tokenFile")
            ?.let { path -> tokenRoot?.let { root -> readToken(File(path), root) } }
        if (email.isBlank()) email = token?.let { tokenEmail(it) }.orEmpty()
        if (email.isBlank()) throw IllegalArgumentException("the Foxy config has no account email")
        if (password.isEmpty() && token == null) {
            throw IllegalArgumentException("the Foxy config has no password or token")
        }
        return FoxyImport(FoxyAccount(email, password), foxyLaneFrom(settings), token)
    }

    private fun readToken(path: File, root: File): String? {
        val file = runCatching { path.canonicalFile }.getOrNull() ?: return null
        val base = runCatching { root.canonicalFile }.getOrNull() ?: return null
        if (!file.path.startsWith(base.path + File.separator)) return null
        if (!file.isFile || file.length() !in 1..MAX_TOKEN_BYTES) return null
        return runCatching { file.readText() }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    private fun foxyLaneFrom(settings: JsonObject): LaneSettings = LaneSettings(
        kind = LaneKind.FOXY,
        region = settings.text("country").orEmpty(),
        city = settings.text("city").orEmpty(),
        carrier = settings.text("carrier") ?: "auto",
    )

    private fun foxyGrant(text: String, value: JsonObject): FoxyImport? {
        if (value.text("access_token").isNullOrEmpty()) return null
        return FoxyImport(
            FoxyAccount(value.text("email").orEmpty(), ""),
            LaneSettings(kind = LaneKind.FOXY),
            text,
        )
    }

    private fun parseFoxyUrl(rest: String): FoxyImport {
        val queryAt = rest.indexOf('?')
        val head = if (queryAt >= 0) rest.substring(0, queryAt) else rest
        val query = if (queryAt >= 0) rest.substring(queryAt + 1) else ""
        val userinfo = head.substringBeforeLast('@', head)
        val colon = userinfo.indexOf(':')
        if (colon < 0) {
            throw IllegalArgumentException(
                "a Foxy link wants foxy://EMAIL:PASSWORD?country=US&city=SFO&carrier=auto",
            )
        }
        val email = percentDecode(userinfo.substring(0, colon))
        val password = percentDecode(userinfo.substring(colon + 1))
        if (email.isEmpty() || password.isEmpty()) {
            throw IllegalArgumentException("a Foxy link needs a non-empty email and password")
        }
        var lane = LaneSettings(kind = LaneKind.FOXY)
        for (pair in query.split('&')) {
            val equals = pair.indexOf('=')
            val key = if (equals >= 0) pair.substring(0, equals) else pair
            val value = decodeComponent(if (equals >= 0) pair.substring(equals + 1) else "")
            lane = when (key) {
                "country", "region" -> lane.copy(region = value)
                "city" -> lane.copy(city = value)
                "carrier" -> lane.copy(carrier = value)
                else -> lane
            }
        }
        return FoxyImport(FoxyAccount(email, password), lane, null)
    }

    private fun parseCredentials(text: String): FoxyImport {
        var email = ""
        var password = ""
        for (line in text.lines()) {
            if (line.startsWith("FOXY_EMAIL=")) email = unquote(line.substringAfter('='))
            else if (line.startsWith("FOXY_PASS=")) password = unquote(line.substringAfter('='))
        }
        if (email.isEmpty()) throw IllegalArgumentException("the Foxy credentials have no FOXY_EMAIL")
        if (password.isEmpty()) throw IllegalArgumentException("the Foxy credentials have no FOXY_PASS")
        return FoxyImport(FoxyAccount(email, password), LaneSettings(kind = LaneKind.FOXY), null)
    }

    private fun tokenEmail(text: String): String? = runCatching {
        val value = Json.parseToJsonElement(text) as? JsonObject
        value?.text("email")?.takeIf { it.isNotBlank() }
    }.getOrNull()

    private fun decodeComponent(raw: String): String =
        runCatching { java.net.URLDecoder.decode(raw, "UTF-8") }.getOrDefault(raw)

    private fun JsonObject.text(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull

    private fun JsonObject.obj(key: String): JsonObject? = this[key] as? JsonObject

    private fun emailFromToken(store: StoreRepository): String? {
        val file = tokenFile(store) ?: return null
        val text = store.readPrivate(file) ?: return null
        return runCatching {
            val value = Json.parseToJsonElement(text)
            (value as? JsonObject)?.get("email")?.let { (it as? JsonPrimitive)?.contentOrNull }
        }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    private fun unquote(raw: String): String {
        val out = StringBuilder()
        var quoted = false
        var index = 0
        while (index < raw.length) {
            val char = raw[index]
            when {
                char == '\'' -> quoted = !quoted
                char == '\\' && !quoted -> {
                    if (index + 1 < raw.length) {
                        out.append(raw[index + 1])
                        index++
                    }
                }
                else -> out.append(char)
            }
            index++
        }
        return out.toString()
    }
}

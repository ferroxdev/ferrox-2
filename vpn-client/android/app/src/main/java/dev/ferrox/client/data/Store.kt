package dev.ferrox.client.data

import android.content.Context
import dev.ferrox.client.model.Store
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream

class StoreRepository(context: Context) {
    private val appContext = context.applicationContext

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = true
        coerceInputValues = true
    }

    val root: File = File(appContext.filesDir, "ferrox").apply { mkdirs() }
    val configDir: File = File(root, "config").apply { mkdirs() }
    val stateDir: File = File(root, "state").apply { mkdirs() }
    val laneDir: File = File(stateDir, "lane-accounts").apply { mkdirs() }
    val storeFile: File = File(root, "store.json")
    private val backupFile: File = File(root, "store.json.bak")

    /** Whether a saved store exists at all: distinguishes a fresh install from an explicit stored choice. */
    val hasSavedStore: Boolean
        get() = storeFile.isFile || backupFile.isFile

    @Volatile
    var loadError: String? = null
        private set

    private var knownGood: Pair<Long, Long>? = null

    private fun rememberGood() {
        knownGood = if (storeFile.isFile) {
            storeFile.length() to storeFile.lastModified()
        } else {
            null
        }
    }

    fun load(): Store {
        loadError = null
        val primary = decode(storeFile)
        if (primary.first != null) {
            rememberGood()
            return primary.first!!
        }
        val backup = decode(backupFile)
        if (backup.first != null) {
            if (primary.second) quarantine(storeFile)
            bestEffort { backupFile.copyTo(storeFile, overwrite = true) }
            return backup.first!!
        }
        if (primary.second || backup.second) {
            if (primary.second) quarantine(storeFile)
            if (backup.second) quarantine(backupFile)
            loadError = "The saved store was unreadable; a copy was kept and settings were reset"
        }
        return Store()
    }

    private fun readCapped(file: File, cap: Int = 64 * 1024 * 1024): String? {
        val out = java.io.ByteArrayOutputStream()
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (out.size() + read > cap) return null
                out.write(buffer, 0, read)
            }
        }
        return out.toString(Charsets.UTF_8.name())
    }

    private fun decode(file: File): Pair<Store?, Boolean> {
        if (!file.isFile) return null to false
        val text = runCatching { readCapped(file) }.getOrNull() ?: return null to true
        val store = runCatching {
            json.decodeFromString(Store.serializer(), text)
        }.getOrNull()
        return store to (store == null)
    }

    private fun quarantine(file: File) {
        val target = File(root, "${file.name}.corrupt-${System.currentTimeMillis()}")
        bestEffort { file.renameTo(target) }
    }

    @Synchronized
    fun save(store: Store) {
        val text = json.encodeToString(Store.serializer(), store)
        val temp = File(root, "store.json.tmp")
        temp.delete()
        try {
            FileOutputStream(temp).use { output ->
                output.write(text.toByteArray(Charsets.UTF_8))
                output.fd.sync()
            }
            val unchanged = knownGood != null && storeFile.isFile &&
                knownGood == (storeFile.length() to storeFile.lastModified())
            val currentValid = unchanged || (storeFile.isFile &&
                runCatching {
                    val current = readCapped(storeFile) ?: return@runCatching false
                    json.decodeFromString(Store.serializer(), current)
                }.isSuccess)
            if (currentValid) {
                bestEffort {
                    val backupTemp = File(root, "store.json.bak.tmp")
                    backupTemp.delete()
                    FileOutputStream(backupTemp).use { output ->
                        storeFile.inputStream().use { input -> input.copyTo(output) }
                        output.fd.sync()
                    }
                    if (!backupTemp.renameTo(backupFile)) {
                        storeFile.copyTo(backupFile, overwrite = true)
                        backupTemp.delete()
                    }
                }
            }
            if (!temp.renameTo(storeFile)) {
                FileOutputStream(storeFile).use { output ->
                    output.write(text.toByteArray(Charsets.UTF_8))
                    output.fd.sync()
                }
            }
            rememberGood()
        } finally {
            temp.delete()
        }
    }

    fun writeConfig(name: String, text: String): File {
        val file = File(configDir, name)
        writePrivate(file, text)
        return file
    }

    fun clearConfigs() {
        configDir.listFiles()?.forEach { it.delete() }
    }

    fun writePrivate(file: File, text: String) {
        file.parentFile?.mkdirs()
        file.writeText(text)
        bestEffort { file.setReadable(false, false) }
        bestEffort { file.setReadable(true, true) }
        bestEffort { file.setWritable(false, false) }
        bestEffort { file.setWritable(true, true) }
    }

    fun readPrivate(file: File): String? =
        runCatching { file.readText() }.getOrNull()?.takeIf { it.isNotBlank() }
}

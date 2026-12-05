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

    @Volatile
    var loadError: String? = null
        private set

    fun load(): Store {
        loadError = null
        val primary = decode(storeFile)
        if (primary.first != null) return primary.first!!
        val backup = decode(backupFile)
        if (backup.first != null) {
            if (primary.second) quarantine(storeFile)
            runCatching { backupFile.copyTo(storeFile, overwrite = true) }
            return backup.first!!
        }
        if (primary.second || backup.second) {
            if (primary.second) quarantine(storeFile)
            if (backup.second) quarantine(backupFile)
            loadError = "The saved store was unreadable; a copy was kept and settings were reset"
        }
        return Store()
    }

    private fun decode(file: File): Pair<Store?, Boolean> {
        if (!file.isFile) return null to false
        val text = runCatching { file.readText() }.getOrNull() ?: return null to true
        val store = runCatching {
            json.decodeFromString(Store.serializer(), text)
        }.getOrNull()
        return store to (store == null)
    }

    private fun quarantine(file: File) {
        val target = File(root, "${file.name}.corrupt-${System.currentTimeMillis()}")
        runCatching { file.renameTo(target) }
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
            val currentValid = storeFile.isFile &&
                runCatching {
                    json.decodeFromString(Store.serializer(), storeFile.readText())
                }.isSuccess
            if (currentValid) {
                runCatching { storeFile.copyTo(backupFile, overwrite = true) }
            }
            if (!temp.renameTo(storeFile)) {
                FileOutputStream(storeFile).use { output ->
                    output.write(text.toByteArray(Charsets.UTF_8))
                    output.fd.sync()
                }
            }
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
        runCatching { file.setReadable(false, false) }
        runCatching { file.setReadable(true, true) }
        runCatching { file.setWritable(false, false) }
        runCatching { file.setWritable(true, true) }
    }

    fun readPrivate(file: File): String? =
        runCatching { file.readText() }.getOrNull()?.takeIf { it.isNotBlank() }
}

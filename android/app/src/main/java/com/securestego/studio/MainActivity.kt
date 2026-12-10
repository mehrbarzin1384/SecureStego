package com.securestego.studio

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.MimeTypeMap
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

class MainActivity : Activity() {

    private lateinit var webView: WebView
    private var filePathCallback: ValueCallback<Array<Uri>>? = null
    private val executor = Executors.newCachedThreadPool()

    private val jobs = ConcurrentHashMap<String, JSONObject>()
    private val results = ConcurrentHashMap<String, ResultEntry>()
    private val embedSessions = ConcurrentHashMap<String, MutableList<Pair<String, ByteArray>>>()
    private val rateLimiter = RateLimiter(5, 60)

    companion object {
        private const val FILE_CHOOSER_REQ = 1001
    }

    data class ResultEntry(
        val bytes: ByteArray,
        val filename: String,
        val mime: String
    )

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != FILE_CHOOSER_REQ) return
        val cb = filePathCallback
        filePathCallback = null
        if (cb == null) return

        if (resultCode != RESULT_OK || data == null) {
            cb.onReceiveValue(null)
            return
        }

        val uris = mutableListOf<Uri>()
        val clip = data.clipData
        if (clip != null) {
            for (i in 0 until clip.itemCount) {
                uris.add(clip.getItemAt(i).uri)
            }
        } else {
            data.data?.let { uris.add(it) }
        }
        cb.onReceiveValue(if (uris.isEmpty()) null else uris.toTypedArray())
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        webView = WebView(this)
        setContentView(webView)

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = true
            allowFileAccessFromFileURLs = true
        }
        webView.setBackgroundColor(0xFF070B14.toInt())
        webView.webViewClient = WebViewClient()

        webView.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                webView: WebView?,
                filePathCallback: ValueCallback<Array<Uri>>?,
                fileChooserParams: FileChooserParams?
            ): Boolean {
                this@MainActivity.filePathCallback?.onReceiveValue(null)
                this@MainActivity.filePathCallback = filePathCallback
                val intent = fileChooserParams?.createIntent() ?: Intent(Intent.ACTION_GET_CONTENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }
                if (fileChooserParams?.mode == FileChooserParams.MODE_OPEN_MULTIPLE) {
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                }
                return try {
                    @Suppress("DEPRECATION")
                    startActivityForResult(intent, FILE_CHOOSER_REQ)
                    true
                } catch (_: Exception) {
                    this@MainActivity.filePathCallback = null
                    false
                }
            }
        }

        webView.addJavascriptInterface(AndroidBridge(), "AndroidBridge")
        webView.loadUrl("file:///android_asset/web/index.html")
    }

    override fun onDestroy() {
        super.onDestroy()
        executor.shutdownNow()
    }

    inner class AndroidBridge {

        @JavascriptInterface
        fun getHealth(): String {
            return JSONObject().apply {
                put("status", "ok")
                put("rate_limit", JSONObject(rateLimiter.statusMap()))
            }.toString()
        }

        @JavascriptInterface
        fun inspectImage(base64Data: String, filename: String): String {
            return try {
                val raw = Base64.decode(base64Data, Base64.DEFAULT)
                val info = FastStegoEngine.inspectImageBytes(raw)
                JSONObject().apply {
                    put("ok", true)
                    put("width", info.width)
                    put("height", info.height)
                    put("format", info.format)
                    put("megapixels", info.megapixels)
                    put("max_bytes", info.maxBytes)
                    put("max_kb", info.maxKb)
                    put("max_mb", info.maxMb)
                    put("filename", filename)
                }.toString()
            } catch (e: Exception) {
                JSONObject().apply {
                    put("ok", false)
                    put("error", e.message ?: "تصویر نامعتبر است")
                }.toString()
            }
        }

        @JavascriptInterface
        fun beginEmbedSession(): String {
            val sid = UUID.randomUUID().toString().replace("-", "")
            embedSessions[sid] = mutableListOf()
            return sid
        }

        @JavascriptInterface
        fun addEmbedFile(sessionId: String, name: String, b64: String): Boolean {
            val list = embedSessions[sessionId] ?: return false
            val bytes = Base64.decode(b64, Base64.DEFAULT)
            synchronized(list) {
                list.add(name to bytes)
            }
            return true
        }

        @JavascriptInterface
        fun cancelEmbedSession(sessionId: String) {
            embedSessions.remove(sessionId)
        }

        @JavascriptInterface
        fun startEmbedSession(
            sessionId: String,
            carrierB64: String,
            carrierName: String,
            password: String,
            mode: String,
            textContent: String,
            layersCsv: String
        ): String {
            val stagedFiles = embedSessions.remove(sessionId) ?: emptyList()
            val jobId = UUID.randomUUID().toString().replace("-", "")
            jobs[jobId] = JSONObject().apply {
                put("status", "running")
                put("progress", 0)
                put("message", "در حال آماده‌سازی...")
            }

            executor.execute {
                val pwBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    val carrierBytes = Base64.decode(carrierB64, Base64.DEFAULT)
                    val layerPool = layersCsv.split(",").map { it.trim() }.filter { it.isNotEmpty() }

                    val rawData: ByteArray
                    val dataType: String
                    val ext: String

                    if (mode == "text") {
                        rawData = textContent.toByteArray(Charsets.UTF_8)
                        dataType = "text"
                        ext = ".txt"
                    } else {
                        if (stagedFiles.isEmpty()) {
                            throw IllegalArgumentException("حداقل یک فایل برای پنهان‌سازی انتخاب کنید.")
                        }
                        if (stagedFiles.size == 1) {
                            rawData = stagedFiles[0].second
                            dataType = "file"
                            val dot = stagedFiles[0].first.lastIndexOf('.')
                            ext = if (dot >= 0) stagedFiles[0].first.substring(dot) else ".bin"
                        } else {
                            rawData = ZipHelper.packFiles(stagedFiles)
                            dataType = "file"
                            ext = ".zip"
                        }
                    }

                    val encrypted = CryptoEngine.encrypt(rawData, dataType, ext, pwBytes, layerPool) { pct, msg ->
                        jobs[jobId] = JSONObject().apply {
                            put("status", "running")
                            put("progress", (pct * 0.45).toInt())
                            put("message", msg)
                        }
                    }

                    val stegoPng = FastStegoEngine.embedBytes(carrierBytes, encrypted, pwBytes) { pct, msg ->
                        jobs[jobId] = JSONObject().apply {
                            put("status", "running")
                            put("progress", 45 + (pct * 0.55).toInt())
                            put("message", msg)
                        }
                    }

                    val resultId = UUID.randomUUID().toString().replace("-", "")
                    val stem = carrierName.substringBeforeLast('.').ifEmpty { "stego" }
                    val outName = "${stem}_secure.png"
                    results[resultId] = ResultEntry(stegoPng, outName, "image/png")

                    jobs[jobId] = JSONObject().apply {
                        put("status", "done")
                        put("progress", 100)
                        put("message", "عملیات پنهان‌سازی با موفقیت کامل شد!")
                        put("result", JSONObject().apply {
                            put("result_id", resultId)
                            put("filename", outName)
                            put("output_size", stegoPng.size)
                            put("layers_used", layerPool.size)
                        })
                    }
                } catch (e: Exception) {
                    jobs[jobId] = JSONObject().apply {
                        put("status", "error")
                        put("progress", 0)
                        put("error", e.message ?: "خطا در پنهان‌سازی")
                        put("message", e.message ?: "خطا در پنهان‌سازی")
                    }
                } finally {
                    SecureMemory.wipe(pwBytes)
                }
            }
            return JSONObject().put("job_id", jobId).toString()
        }

        @JavascriptInterface
        fun startExtract(imageB64: String, password: String): String {
            try {
                rateLimiter.check()
            } catch (e: Exception) {
                return JSONObject().apply {
                    put("error", e.message)
                }.toString()
            }

            val jobId = UUID.randomUUID().toString().replace("-", "")
            jobs[jobId] = JSONObject().apply {
                put("status", "running")
                put("progress", 0)
                put("message", "در حال آماده‌سازی استخراج...")
            }

            executor.execute {
                val pwBytes = password.toByteArray(Charsets.UTF_8)
                try {
                    val imgBytes = Base64.decode(imageB64, Base64.DEFAULT)
                    val encrypted = FastStegoEngine.extractBytes(imgBytes, pwBytes) { pct, msg ->
                        jobs[jobId] = JSONObject().apply {
                            put("status", "running")
                            put("progress", (pct * 0.50).toInt())
                            put("message", msg)
                        }
                    }

                    val decrypted = CryptoEngine.decrypt(encrypted, pwBytes) { pct, msg ->
                        jobs[jobId] = JSONObject().apply {
                            put("status", "running")
                            put("progress", 50 + (pct * 0.50).toInt())
                            put("message", msg)
                        }
                    }
                    rateLimiter.success()

                    val resultId = UUID.randomUUID().toString().replace("-", "")
                    val extClean = when {
                        decrypted.ext.startsWith(".") -> decrypted.ext
                        decrypted.ext.isNotEmpty() -> ".${decrypted.ext}"
                        else -> ""
                    }
                    var outName = "extracted${extClean.ifEmpty { ".bin" }}"
                    var mime = MimeTypeMap.getSingleton()
                        .getMimeTypeFromExtension(extClean.removePrefix("."))
                        ?: "application/octet-stream"

                    var previewText: String? = null
                    var previewImg: String? = null
                    var zipEntries: JSONArray? = null

                    if (decrypted.dataType == "text") {
                        previewText = String(decrypted.data, Charsets.UTF_8)
                        outName = "secret_message.txt"
                        mime = "text/plain"
                    } else if (extClean.lowercase() in setOf(".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp")) {
                        previewImg = "data:$mime;base64,${Base64.encodeToString(decrypted.data, Base64.NO_WRAP)}"
                    } else if (extClean.lowercase() == ".zip") {
                        try {
                            val entries = ZipHelper.inspectZip(decrypted.data)
                            zipEntries = JSONArray().apply {
                                entries.forEach { e ->
                                    put(JSONObject(e))
                                }
                            }
                        } catch (_: Exception) {}
                    }

                    results[resultId] = ResultEntry(decrypted.data, outName, mime)

                    jobs[jobId] = JSONObject().apply {
                        put("status", "done")
                        put("progress", 100)
                        put("message", "اطلاعات با موفقیت رمزگشایی و استخراج شد!")
                        put("result", JSONObject().apply {
                            put("result_id", resultId)
                            put("data_type", decrypted.dataType)
                            put("ext", extClean)
                            put("filename", outName)
                            put("size", decrypted.data.size)
                            if (previewText != null) put("preview_text", previewText)
                            if (previewImg != null) put("preview_image", previewImg)
                            if (zipEntries != null) put("zip_entries", zipEntries)
                            put("rate_limit", JSONObject(rateLimiter.statusMap()))
                        })
                    }
                } catch (e: Exception) {
                    rateLimiter.fail()
                    jobs[jobId] = JSONObject().apply {
                        put("status", "error")
                        put("progress", 0)
                        put("error", e.message ?: "خطا در استخراج")
                        put("message", e.message ?: "خطا در استخراج")
                        put("result", JSONObject().put("rate_limit", JSONObject(rateLimiter.statusMap())))
                    }
                } finally {
                    SecureMemory.wipe(pwBytes)
                }
            }
            return JSONObject().put("job_id", jobId).toString()
        }

        @JavascriptInterface
        fun getProgress(jobId: String): String {
            return (jobs[jobId] ?: JSONObject().put("status", "error").put("error", "Job not found")).toString()
        }

        @JavascriptInterface
        fun saveResult(resultId: String): String {
            val item = results[resultId]
                ?: return JSONObject().put("ok", false).put("error", "فایل یافت نشد.").toString()

            return try {
                val savedPath = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val values = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, item.filename)
                        put(MediaStore.Downloads.MIME_TYPE, item.mime)
                        put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/SecureStego")
                    }
                    val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                        ?: throw IllegalStateException("خطا در ایجاد فایل خروجی")
                    contentResolver.openOutputStream(uri)?.use { it.write(item.bytes) }
                    "Downloads/SecureStego/${item.filename}"
                } else {
                    @Suppress("DEPRECATION")
                    val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "SecureStego")
                    dir.mkdirs()
                    val outFile = File(dir, item.filename)
                    FileOutputStream(outFile).use { it.write(item.bytes) }
                    outFile.absolutePath
                }
                JSONObject().put("ok", true).put("path", savedPath).toString()
            } catch (e: Exception) {
                JSONObject().put("ok", false).put("error", e.message ?: "خطا در ذخیره فایل").toString()
            }
        }
    }
}

package com.securestego.studio

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZInputStream
import org.tukaani.xz.XZOutputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object SecureMemory {
    fun wipe(buf: ByteArray) {
        buf.fill(0)
    }
}

private fun sha256(data: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(data)

private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    return mac.doFinal(data)
}

private fun intToBigEndian(v: Int): ByteArray =
    ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(v).array()

private fun longToBigEndian(v: Long): ByteArray =
    ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

class FastCSPRNG(seed: ByteArray) {
    private var key: ByteArray = sha256(seed)
    private var counter: Long = 0L
    private var buf: ByteArray = ByteArray(0)
    private var pos: Int = 0

    private fun refill() {
        val counterBytes = longToBigEndian(counter)
        val out = ByteArrayOutputStream(128 * 32)
        for (i in 0 until 128) {
            val msg = counterBytes + intToBigEndian(i)
            out.write(hmacSha256(key, msg))
        }
        counter += 1L
        key = hmacSha256(key, counterBytes)
        buf = out.toByteArray()
        pos = 0
    }

    fun getBytes(n: Int): ByteArray {
        val result = ByteArray(n)
        var written = 0
        while (written < n) {
            if (pos >= buf.size) {
                refill()
            }
            val avail = buf.size - pos
            val take = minOf(avail, n - written)
            System.arraycopy(buf, pos, result, written, take)
            pos += take
            written += take
        }
        return result
    }

    fun getUint32(): Long {
        val raw = getBytes(4)
        return ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
    }
}

object KeyDerivation {
    private const val ARGON2_TIME = 4
    private const val ARGON2_MEM = 131072 // 128 MB
    private const val ARGON2_PAR = 4
    private const val ARGON2_HASH_LEN = 32

    fun masterKey(passphrase: ByteArray, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(ARGON2_TIME)
            .withMemoryAsKB(ARGON2_MEM)
            .withParallelism(ARGON2_PAR)
            .withSalt(salt)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val out = ByteArray(ARGON2_HASH_LEN)
        gen.generateBytes(passphrase, out)
        return out
    }

    fun subkey(master: ByteArray, info: String, length: Int = 32): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(
            HKDFParameters(
                master,
                "SecureStego-v3-HKDF".toByteArray(Charsets.UTF_8),
                info.toByteArray(Charsets.UTF_8)
            )
        )
        val out = ByteArray(length)
        hkdf.generateBytes(out, 0, length)
        return out
    }
}

object LayerOrderDeriver {
    private val ORDER_INFO = "SecureStego-v3-layer-order".toByteArray(Charsets.UTF_8)
    private val SALT_INFO = "SecureStego-v3-layer-salt".toByteArray(Charsets.UTF_8)
    private val NONCE_INFO = "SecureStego-v3-layer-nonce".toByteArray(Charsets.UTF_8)

    fun deriveOrder(master: ByteArray, pool: List<String>): List<String> {
        require(pool.isNotEmpty()) { "الگوریتمی انتخاب نشده است." }
        val seed = hmacSha256(master, ORDER_INFO)
        val items = pool.toMutableList()
        val rng = FastCSPRNG(seed)
        for (i in items.size - 1 downTo 1) {
            val j = (rng.getUint32() % (i + 1).toLong()).toInt()
            val tmp = items[i]
            items[i] = items[j]
            items[j] = tmp
        }
        return items
    }

    fun deriveLayerSalt(master: ByteArray, layerIndex: Int): ByteArray {
        val seed = hmacSha256(master, SALT_INFO + intToBigEndian(layerIndex))
        return seed.copyOfRange(0, 16)
    }

    fun deriveLayerNonce(master: ByteArray, layerIndex: Int, sessionRand: ByteArray): ByteArray {
        val seed = hmacSha256(master, NONCE_INFO + intToBigEndian(layerIndex) + sessionRand)
        return seed.copyOfRange(0, 12)
    }
}

data class DecryptedPayload(
    val data: ByteArray,
    val dataType: String,
    val ext: String
)

object CryptoEngine {
    val SUPPORTED = listOf("AES256", "CHACHA20")
    const val MAX_LAYERS = 8
    const val ENVELOPE_SIZE = 16 + 16 + 1 + 32 // 65 bytes
    private val rng = SecureRandom()

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun aeadEncrypt(algo: String, key: ByteArray, nonce: ByteArray, plain: ByteArray): ByteArray {
        return if (algo == "AES256") {
            val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
            cipher.init(true, AEADParameters(KeyParameter(key), 128, nonce))
            val out = ByteArray(cipher.getOutputSize(plain.size))
            val len = cipher.processBytes(plain, 0, plain.size, out, 0)
            val fin = cipher.doFinal(out, len)
            out.copyOfRange(0, len + fin)
        } else {
            val cipher = ChaCha20Poly1305()
            cipher.init(true, ParametersWithIV(KeyParameter(key), nonce))
            val out = ByteArray(cipher.getOutputSize(plain.size))
            val len = cipher.processBytes(plain, 0, plain.size, out, 0)
            val fin = cipher.doFinal(out, len)
            out.copyOfRange(0, len + fin)
        }
    }

    private fun aeadDecrypt(algo: String, key: ByteArray, nonce: ByteArray, cipherText: ByteArray): ByteArray {
        return if (algo == "AES256") {
            val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
            cipher.init(false, AEADParameters(KeyParameter(key), 128, nonce))
            val out = ByteArray(cipher.getOutputSize(cipherText.size))
            val len = cipher.processBytes(cipherText, 0, cipherText.size, out, 0)
            val fin = cipher.doFinal(out, len)
            out.copyOfRange(0, len + fin)
        } else {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, ParametersWithIV(KeyParameter(key), nonce))
            val out = ByteArray(cipher.getOutputSize(cipherText.size))
            val len = cipher.processBytes(cipherText, 0, cipherText.size, out, 0)
            val fin = cipher.doFinal(out, len)
            out.copyOfRange(0, len + fin)
        }
    }

    private fun xzCompress(raw: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream()
        XZOutputStream(baos, LZMA2Options(6)).use { it.write(raw) }
        return baos.toByteArray()
    }

    private fun xzDecompress(compressed: ByteArray): ByteArray {
        XZInputStream(ByteArrayInputStream(compressed)).use { return it.readBytes() }
    }

    fun encrypt(
        raw: ByteArray,
        dataType: String,
        ext: String,
        passphrase: ByteArray,
        pool: List<String>,
        progressCb: ((Int, String) -> Unit)? = null
    ): ByteArray {
        require(pool.isNotEmpty() && pool.size <= MAX_LAYERS) { "تعداد لایه‌ها نامعتبر است." }
        pool.forEach { require(it in SUPPORTED) { "الگوریتم ناشناخته: $it" } }

        progressCb?.invoke(5, "فشرده‌سازی داده با الگوریتم LZMA...")
        val compressed = xzCompress(raw)
        val inner = buildInner(dataType, ext, compressed)

        progressCb?.invoke(15, "تولید کلید اصلی با Argon2id (128MB)...")
        val masterSalt = ByteArray(16).also { rng.nextBytes(it) }
        val sessionRand = ByteArray(16).also { rng.nextBytes(it) }
        val master = KeyDerivation.masterKey(passphrase, masterSalt)

        progressCb?.invoke(35, "مشتق‌سازی ترتیب لایه‌های رمزنگاری...")
        val ordered = LayerOrderDeriver.deriveOrder(master, pool)

        var current = inner
        val nLayers = ordered.size
        for ((idx, algo) in ordered.withIndex()) {
            val pct = 40 + ((idx.toFloat() / nLayers) * 40).toInt()
            progressCb?.invoke(pct, "رمزنگاری لایه ${idx + 1} از $nLayers ($algo)...")
            val layerSalt = LayerOrderDeriver.deriveLayerSalt(master, idx)
            val layerNonce = LayerOrderDeriver.deriveLayerNonce(master, idx, sessionRand)
            val key = KeyDerivation.subkey(master, "layer-$idx-$algo-${layerSalt.toHex()}", 32)
            current = aeadEncrypt(algo, key, layerNonce, current)
        }

        progressCb?.invoke(85, "ساخت پاکت امنیتی و امضای HMAC...")
        val env = ByteArray(33)
        System.arraycopy(masterSalt, 0, env, 0, 16)
        System.arraycopy(sessionRand, 0, env, 16, 16)
        env[32] = ordered.size.toByte()

        val macKey = KeyDerivation.subkey(master, "envelope-mac", 32)
        val envMac = hmacSha256(macKey, env)

        progressCb?.invoke(90, "رمزنگاری لایه‌ای کامل شد.")
        return env + envMac + current
    }

    fun decrypt(
        payload: ByteArray,
        passphrase: ByteArray,
        progressCb: ((Int, String) -> Unit)? = null
    ): DecryptedPayload {
        if (payload.size < ENVELOPE_SIZE) {
            throw IllegalArgumentException("داده استخراج‌شده نامعتبر است.")
        }

        val env = payload.copyOfRange(0, 33)
        val envMac = payload.copyOfRange(33, 65)
        val ciphertext = payload.copyOfRange(65, payload.size)

        val masterSalt = env.copyOfRange(0, 16)
        val sessionRand = env.copyOfRange(16, 32)
        val layerCount = env[32].toInt() and 0xFF

        if (layerCount < 1 || layerCount > MAX_LAYERS) {
            throw IllegalArgumentException("رمز عبور اشتباه است یا داده نامعتبر می‌باشد.")
        }

        progressCb?.invoke(10, "مشتق‌سازی کلید اصلی با Argon2id...")
        val master = KeyDerivation.masterKey(passphrase, masterSalt)

        progressCb?.invoke(40, "بررسی اصالت و یکپارچگی پاکت (HMAC)...")
        val macKey = KeyDerivation.subkey(master, "envelope-mac", 32)
        val expected = hmacSha256(macKey, env)
        if (!MessageDigest.isEqual(expected, envMac)) {
            throw IllegalArgumentException("رمز عبور اشتباه است یا تصویر دستکاری شده است.")
        }

        val candidates = candidatePipelines(layerCount)
        var lastError: Exception? = null

        for ((ci, candidate) in candidates.withIndex()) {
            val pct = 50 + ((ci.toFloat() / maxOf(candidates.size, 1)) * 40).toInt()
            progressCb?.invoke(pct, "رمزگشایی لایه‌های امنیتی...")
            val ordered = LayerOrderDeriver.deriveOrder(master, candidate)
            try {
                val result = tryDecrypt(master, sessionRand, ordered, ciphertext)
                progressCb?.invoke(95, "رمزگشایی و بازگشایی داده با موفقیت انجام شد.")
                return parseInner(result)
            } catch (e: Exception) {
                lastError = e
            }
        }

        throw IllegalArgumentException("رمز عبور اشتباه است یا تصویر دستکاری شده است.", lastError)
    }

    private fun tryDecrypt(
        master: ByteArray,
        sessionRand: ByteArray,
        ordered: List<String>,
        ciphertext: ByteArray
    ): ByteArray {
        var current = ciphertext
        for (idx in ordered.size - 1 downTo 0) {
            val algo = ordered[idx]
            val layerSalt = LayerOrderDeriver.deriveLayerSalt(master, idx)
            val layerNonce = LayerOrderDeriver.deriveLayerNonce(master, idx, sessionRand)
            val key = KeyDerivation.subkey(master, "layer-$idx-$algo-${layerSalt.toHex()}", 32)
            current = aeadDecrypt(algo, key, layerNonce, current)
        }
        return current
    }

    private fun candidatePipelines(layerCount: Int): List<List<String>> {
        val result = mutableListOf<List<String>>()
        if (layerCount == 1) {
            for (a in SUPPORTED) result.add(listOf(a))
        } else if (layerCount == 2) {
            result.add(listOf("AES256", "CHACHA20"))
            result.add(listOf("CHACHA20", "AES256"))
        }
        return result
    }

    private fun buildInner(dataType: String, ext: String, compressed: ByteArray): ByteArray {
        val extBytes = ext.toByteArray(Charsets.UTF_8).let { if (it.size > 32) it.copyOfRange(0, 32) else it }
        val out = ByteArrayOutputStream(3 + extBytes.size + compressed.size)
        out.write(0x03)
        out.write(if (dataType == "file") 0x01 else 0x00)
        out.write(extBytes.size)
        out.write(extBytes)
        out.write(compressed)
        return out.toByteArray()
    }

    private fun parseInner(inner: ByteArray): DecryptedPayload {
        if (inner.size < 3) throw IllegalArgumentException("Inner data too short.")
        if (inner[0].toInt() != 0x03) throw IllegalArgumentException("Inner version mismatch.")
        val dtype = inner[1].toInt() and 0xFF
        val extLen = inner[2].toInt() and 0xFF
        if (inner.size < 3 + extLen) throw IllegalArgumentException("Inner header truncated.")
        val ext = String(inner, 3, extLen, Charsets.UTF_8)
        val compressed = inner.copyOfRange(3 + extLen, inner.size)
        val raw = xzDecompress(compressed)
        return DecryptedPayload(raw, if (dtype == 0x01) "file" else "text", ext)
    }
}

data class ImageInfo(
    val width: Int,
    val height: Int,
    val format: String,
    val megapixels: Double,
    val maxBytes: Int,
    val maxKb: Double,
    val maxMb: Double
)

object FastStegoEngine {
    private fun deriveSeed(passphrase: ByteArray): ByteArray =
        sha256("stego-seed-v3.1.2".toByteArray(Charsets.UTF_8) + passphrase)

    private fun deriveRoundKeys(seed: ByteArray, nRounds: Int = 4): LongArray {
        val prefix = "feistel-round-".toByteArray(Charsets.UTF_8)
        return LongArray(nRounds) { r ->
            val h = sha256(seed + prefix + intToBigEndian(r))
            ByteBuffer.wrap(h, 0, 4).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
        }
    }

    private fun feistelRound(x: Long, key: Long): Long {
        var u = (x xor (key and 0xFFFFFFFFL)) and 0xFFFFFFFFL
        u = (u xor (u ushr 16)) and 0xFFFFFFFFL
        u = (u * 0x7FEB352DL) and 0xFFFFFFFFL
        u = (u xor (u ushr 15)) and 0xFFFFFFFFL
        u = (u * 0x846CA68BL) and 0xFFFFFFFFL
        u = (u xor (u ushr 16)) and 0xFFFFFFFFL
        return u
    }

    private fun feistelEncrypt(x: Long, roundKeys: LongArray, halfBits: Int, halfMask: Long): Long {
        var l = (x ushr halfBits) and halfMask
        var r = x and halfMask
        for (k in roundKeys) {
            val f = feistelRound(r, k) and halfMask
            val nextL = r
            val nextR = l xor f
            l = nextL
            r = nextR
        }
        return ((l shl halfBits) or r) and 0xFFFFFFFFL
    }

    private fun generatePositions(
        totalPixels: Int,
        numPositions: Int,
        passphrase: ByteArray,
        progressCb: ((Int, String) -> Unit)? = null
    ): IntArray {
        if (numPositions <= 0) return IntArray(0)
        require(numPositions <= totalPixels) {
            "درخواست $numPositions موقعیت از $totalPixels پیکسل ناممکن است."
        }

        val seed = deriveSeed(passphrase)
        val roundKeys = deriveRoundKeys(seed, 4)

        var bits = maxOf(2, 32 - Integer.numberOfLeadingZeros(totalPixels - 1))
        if (bits % 2 == 1) bits += 1
        val halfBits = bits / 2
        val halfMask = (1L shl halfBits) - 1L
        val domainSize = 1L shl bits

        val positions = IntArray(numPositions)
        var count = 0
        var x = 0L
        val reportStep = maxOf(1, numPositions / 20)

        while (count < numPositions && x < domainSize) {
            val y = feistelEncrypt(x, roundKeys, halfBits, halfMask)
            if (y < totalPixels.toLong()) {
                positions[count] = y.toInt()
                count++
                if (progressCb != null && count % reportStep == 0) {
                    val pct = minOf(99, (count * 100L / numPositions).toInt())
                    progressCb(pct, "پراکنده‌سازی Feistel: $count / $numPositions بیت")
                }
            }
            x++
        }

        if (count < numPositions) {
            throw IllegalStateException("ناتوان در تولید موقعیت کافی: $count/$numPositions.")
        }
        progressCb?.invoke(100, "تولید موقعیت‌های پیکسلی کامل شد.")
        return positions
    }

    fun inspectImageBytes(imageBytes: ByteArray): ImageInfo {
        val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size, opts)
        val w = opts.outWidth
        val h = opts.outHeight
        require(w > 0 && h > 0) { "تصویر نامعتبر است." }
        val fmt = (opts.outMimeType ?: "image/unknown").substringAfter("/").uppercase()
        val totalChannels = w.toLong() * h.toLong() * 3L
        val maxPayload = maxOf(0L, (totalChannels / 8L) - 4L - CryptoEngine.ENVELOPE_SIZE - 32L).toInt()
        val mp = kotlin.math.round((w * h / 1_000_000.0) * 100.0) / 100.0
        val maxKb = kotlin.math.round((maxPayload / 1024.0) * 10.0) / 10.0
        val maxMb = kotlin.math.round((maxPayload / (1024.0 * 1024.0)) * 100.0) / 100.0
        return ImageInfo(w, h, fmt, mp, maxPayload, maxKb, maxMb)
    }

    private fun decodeUnpremultipliedBitmap(imageBytes: ByteArray): Bitmap {
        val opts = BitmapFactory.Options().apply {
            inPremultiplied = false
            inPreferredConfig = Bitmap.Config.ARGB_8888
            inMutable = true
        }
        val bmp = BitmapFactory.decodeByteArray(imageBytes, 0, imageBytes.size, opts)
            ?: throw IllegalArgumentException("بارگذاری تصویر ممکن نشد.")
        return if (bmp.config != Bitmap.Config.ARGB_8888 || !bmp.isMutable) {
            val copy = bmp.copy(Bitmap.Config.ARGB_8888, true)
            bmp.recycle()
            copy
        } else {
            bmp
        }
    }

    fun embedBytes(
        carrierBytes: ByteArray,
        payload: ByteArray,
        passphrase: ByteArray,
        progressCb: ((Int, String) -> Unit)? = null
    ): ByteArray {
        progressCb?.invoke(0, "بارگذاری تصویر پایه...")
        val bmp = decodeUnpremultipliedBitmap(carrierBytes)
        val w = bmp.width
        val h = bmp.height
        val argb = IntArray(w * h)
        bmp.getPixels(argb, 0, w, 0, 0, w, h)
        bmp.recycle()

        val totalChannels = w * h * 3
        progressCb?.invoke(5, "آماده‌سازی بایت‌های رمزنگاری‌شده...")
        val fullPayload = intToBigEndian(payload.size) + payload
        val totalBits = fullPayload.size * 8

        if (totalBits > totalChannels) {
            val maxKb = totalChannels / 8.0 / 1024.0
            val needKb = totalBits / 8.0 / 1024.0
            throw IllegalArgumentException(
                "ظرفیت تصویر کافی نیست! ظرفیت: %.1f KB — نیاز: %.1f KB".format(maxKb, needKb)
            )
        }

        val positions = generatePositions(totalChannels, totalBits, passphrase) { pct, msg ->
            progressCb?.invoke(5 + (pct * 0.55).toInt(), msg)
        }

        progressCb?.invoke(65, "جاسازی امن بیت‌ها در پیکسل‌های تصویر...")
        for (bitIdx in 0 until totalBits) {
            val byteVal = fullPayload[bitIdx ushr 3].toInt() and 0xFF
            val bit = (byteVal ushr (7 - (bitIdx and 7))) and 1
            val pos = positions[bitIdx]
            val pxIdx = pos / 3
            val ch = pos % 3
            val px = argb[pxIdx]
            val shift = when (ch) {
                0 -> 16 // R
                1 -> 8  // G
                else -> 0 // B
            }
            val mask = (1 shl shift).inv()
            // Force alpha = 0xFF so PNG encoder never premultiplies/drops RGB values
            argb[pxIdx] = (px and mask) or (bit shl shift) or (0xFF shl 24)
        }

        progressCb?.invoke(85, "ساخت خروجی PNG بدون افت کیفیت...")
        val outBmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        outBmp.setPixels(argb, 0, w, 0, 0, w, h)
        val out = ByteArrayOutputStream()
        outBmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        outBmp.recycle()

        progressCb?.invoke(100, "تصویر استگانوگرافی با موفقیت ساخته شد.")
        return out.toByteArray()
    }

    fun extractBytes(
        imageBytes: ByteArray,
        passphrase: ByteArray,
        progressCb: ((Int, String) -> Unit)? = null
    ): ByteArray {
        progressCb?.invoke(0, "بارگذاری تصویر...")
        val bmp = decodeUnpremultipliedBitmap(imageBytes)
        val w = bmp.width
        val h = bmp.height
        val argb = IntArray(w * h)
        bmp.getPixels(argb, 0, w, 0, 0, w, h)
        bmp.recycle()

        val totalChannels = w * h * 3
        if (totalChannels < 32) throw IllegalArgumentException("تصویر نامعتبر است.")

        fun readBitAt(pos: Int): Int {
            val px = argb[pos / 3]
            return when (pos % 3) {
                0 -> (px ushr 16) and 1
                1 -> (px ushr 8) and 1
                else -> px and 1
            }
        }

        progressCb?.invoke(10, "خواندن طول داده پنهان‌شده...")
        val firstPositions = generatePositions(totalChannels, 32, passphrase)
        val lenBytes = ByteArray(4)
        for (i in 0 until 32) {
            if (readBitAt(firstPositions[i]) == 1) {
                lenBytes[i ushr 3] = (lenBytes[i ushr 3].toInt() or (1 shl (7 - (i and 7)))).toByte()
            }
        }
        val payloadLen = ByteBuffer.wrap(lenBytes).order(ByteOrder.BIG_ENDIAN).int
        if (payloadLen <= 0 || payloadLen > totalChannels / 8) {
            throw IllegalArgumentException("رمز عبور اشتباه است یا داده‌ای در این تصویر پنهان نشده.")
        }

        val totalBitsNeeded = 32 + payloadLen * 8
        if (totalBitsNeeded > totalChannels) {
            throw IllegalArgumentException("طول داده استخراج‌شده معتبر نیست.")
        }

        progressCb?.invoke(15, "بازتولید موقعیت‌های Feistel...")
        val allPositions = generatePositions(totalChannels, totalBitsNeeded, passphrase) { pct, msg ->
            progressCb?.invoke(10 + (pct * 0.60).toInt(), msg)
        }

        progressCb?.invoke(75, "استخراج بیت‌ها از پیکسل‌ها...")
        val payload = ByteArray(payloadLen)
        for (i in 0 until payloadLen * 8) {
            if (readBitAt(allPositions[32 + i]) == 1) {
                payload[i ushr 3] = (payload[i ushr 3].toInt() or (1 shl (7 - (i and 7)))).toByte()
            }
        }

        progressCb?.invoke(100, "استخراج با موفقیت کامل شد.")
        return payload
    }
}

class RateLimiter(
    val maxAttempts: Int = 5,
    private val lockSeconds: Int = 60
) {
    var attempts: Int = 0
        private set
    private var lockedUntilMs: Long = 0L

    @Synchronized
    fun check() {
        val now = System.currentTimeMillis()
        if (now < lockedUntilMs) {
            val remaining = ((lockedUntilMs - now) / 1000L).toInt()
            throw IllegalStateException("تعداد تلاش‌های ناموفق بیش از حد مجاز است. $remaining ثانیه صبر کنید.")
        }
        if (now > lockedUntilMs && attempts >= maxAttempts) {
            attempts = 0
        }
    }

    @Synchronized
    fun success() {
        attempts = 0
    }

    @Synchronized
    fun fail() {
        attempts++
        if (attempts >= maxAttempts) {
            lockedUntilMs = System.currentTimeMillis() + lockSeconds * 1000L
        }
    }

    @Synchronized
    fun statusMap(): Map<String, Any> {
        val now = System.currentTimeMillis()
        val locked = now < lockedUntilMs
        val remaining = if (locked) maxOf(0, ((lockedUntilMs - now) / 1000L).toInt()) else 0
        return mapOf(
            "attempts" to attempts,
            "max_attempts" to maxAttempts,
            "locked" to locked,
            "remaining_seconds" to remaining
        )
    }
}

object ZipHelper {
    fun packFiles(files: List<Pair<String, ByteArray>>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            zos.setLevel(0)
            val used = mutableSetOf<String>()
            for ((name, content) in files) {
                val base = name.replace("\\", "/").substringAfterLast("/").ifEmpty { "file.bin" }
                var candidate = base
                var idx = 1
                while (candidate in used) {
                    val dot = base.lastIndexOf('.')
                    candidate = if (dot > 0) {
                        "${base.substring(0, dot)}_$idx${base.substring(dot)}"
                    } else {
                        "${base}_$idx"
                    }
                    idx++
                }
                used.add(candidate)
                val entry = ZipEntry(candidate)
                zos.putNextEntry(entry)
                zos.write(content)
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    fun inspectZip(data: ByteArray): List<Map<String, Any>> {
        val list = mutableListOf<Map<String, Any>>()
        ZipInputStream(ByteArrayInputStream(data)).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                val size = if (entry.size >= 0) entry.size else zis.readBytes().size.toLong()
                list.add(mapOf("name" to entry.name, "size" to size))
                zis.closeEntry()
            }
        }
        return list
    }
}

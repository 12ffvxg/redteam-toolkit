package com.ollie.redteam.crypto

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.tasks.await
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.security.Key
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

@Serializable
data class CryptoConfig(
    val algorithm: String = "AES/GCM/NoPadding",
    val keySize: Int = 256,
    val ivSize: Int = 12,
    val tagSize: Int = 128,
    val pbkdf2Iterations: Int = 100000,
    val saltSize: Int = 32
)

@Serializable
data class EncryptedData(
    val ciphertext: ByteArray,
    val iv: ByteArray,
    val tag: ByteArray,
    val salt: ByteArray?,
    val algorithm: String
)

@Serializable
data class KeyPairData(
    val publicKey: ByteArray,
    val privateKey: ByteArray,
    val algorithm: String
)

class CryptoModule private constructor(context: Context) {
    private val config = CryptoConfig()
    private val masterKey: MasterKey
    private val secureRandom = SecureRandom()
    private val keyCache = java.util.concurrent.ConcurrentHashMap<String, SecretKey>()

    companion object {
        @Volatile private var INSTANCE: CryptoModule? = null
        fun getInstance(context: Context): CryptoModule = INSTANCE ?: synchronized(this) {
            INSTANCE ?: CryptoModule(context.applicationContext).also { INSTANCE = it }
        }
    }

    init {
        val spec = KeyGenParameterSpec.Builder("RedTeamMasterKey", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
            .build()
        masterKey = MasterKey.Builder(context)
            .setKeyGenParameterSpec(spec)
            .build()
    }

    fun encrypt(plaintext: String, context: String): String {
        return encrypt(plaintext.toByteArray(StandardCharsets.UTF_8), context)
    }

    fun encrypt(plaintext: ByteArray, context: String): String {
        val key = deriveKey(context)
        val iv = ByteArray(config.ivSize)
        secureRandom.nextBytes(iv)

        val cipher = Cipher.getInstance(config.algorithm)
        val spec = GCMParameterSpec(config.tagSize, iv)
        cipher.init(Cipher.ENCRYPT_MODE, key, spec)

        val ciphertext = cipher.doFinal(plaintext)
        val tag = ByteArray(config.tagSize / 8)
        System.arraycopy(ciphertext, ciphertext.size - tag.size, tag, 0, tag.size)
        val actualCiphertext = ciphertext.copyOfRange(0, ciphertext.size - tag.size)

        val encrypted = EncryptedData(actualCiphertext, iv, tag, null, config.algorithm)
        return android.util.Base64.encodeToString(Json.encodeToString(encrypted).toByteArray(StandardCharsets.UTF_8), android.util.Base64.NO_WRAP)
    }

    fun decrypt(ciphertextB64: String, context: String): String {
        val json = String(android.util.Base64.decode(ciphertextB64, android.util.Base64.NO_WRAP), StandardCharsets.UTF_8)
        val encrypted = Json.decodeFromString<EncryptedData>(json)
        return decrypt(encrypted, context)
    }

    fun decrypt(encrypted: EncryptedData, context: String): String {
        val key = deriveKey(context)
        val cipher = Cipher.getInstance(config.algorithm)
        val combined = encrypted.ciphertext.copyOf(encrypted.ciphertext.size + encrypted.tag.size)
        System.arraycopy(encrypted.tag, 0, combined, encrypted.ciphertext.size, encrypted.tag.size)

        val spec = GCMParameterSpec(config.tagSize, encrypted.iv)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)

        val plaintext = cipher.doFinal(combined)
        return String(plaintext, StandardCharsets.UTF_8)
    }

    fun encryptFile(inputFile: File, outputFile: File, context: String) {
        val key = deriveKey(context)
        val iv = ByteArray(config.ivSize)
        secureRandom.nextBytes(iv)

        val cipher = Cipher.getInstance(config.algorithm)
        val spec = GCMParameterSpec(config.tagSize, iv)
        cipher.init(Cipher.ENCRYPT_MODE, key, spec)

        FileInputStream(inputFile).use { input ->
            FileOutputStream(outputFile).use { output ->
                output.write(iv)
                val buffer = ByteArray(8192)
                var bytesRead: Int
                while (input.read(buffer).also { bytesRead = it } != -1) {
                    val encrypted = if (bytesRead == buffer.size) {
                        cipher.update(buffer)
                    } else {
                        cipher.update(buffer, 0, bytesRead)
                    }
                    encrypted?.let { output.write(it) }
                }
                val finalBytes = cipher.doFinal()
                finalBytes?.let { output.write(it) }
            }
        }
    }

    fun decryptFile(inputFile: File, outputFile: File, context: String) {
        val key = deriveKey(context)

        FileInputStream(inputFile).use { input ->
            val iv = ByteArray(config.ivSize)
            input.read(iv)

            val cipher = Cipher.getInstance(config.algorithm)
            val spec = GCMParameterSpec(config.tagSize, iv)
            cipher.init(Cipher.DECRYPT_MODE, key, spec)

            FileOutputStream(outputFile).use { output ->
                val buffer = ByteArray(8192)
                var bytesRead: Int
                while (input.read(buffer).also { bytesRead = it } != -1) {
                    val decrypted = if (bytesRead == buffer.size) {
                        cipher.update(buffer)
                    } else {
                        cipher.update(buffer, 0, bytesRead)
                    }
                    decrypted?.let { output.write(it) }
                }
                val finalBytes = cipher.doFinal()
                finalBytes?.let { output.write(it) }
            }
        }
    }

    fun generateKeyPair(algorithm: String = "EC"): KeyPairData {
        val kpg = KeyPairGenerator.getInstance(algorithm)
        if (algorithm == "EC") {
            kpg.initialize(256, secureRandom)
        } else {
            kpg.initialize(2048, secureRandom)
        }
        val kp = kpg.generateKeyPair()
        return KeyPairData(
            publicKey = kp.public.encoded,
            privateKey = kp.private.encoded,
            algorithm = algorithm
        )
    }

    fun deriveSharedSecret(privateKeyBytes: ByteArray, peerPublicKeyBytes: ByteArray, algorithm: String = "X25519"): SecretKey {
        val keyFactory = KeyFactory.getInstance(algorithm)
        val privateSpec = PKCS8EncodedKeySpec(privateKeyBytes)
        val publicSpec = X509EncodedKeySpec(peerPublicKeyBytes)
        val privateKey = keyFactory.generatePrivate(privateSpec)
        val publicKey = keyFactory.generatePublic(publicSpec)

        val agreement = KeyAgreement.getInstance(algorithm)
        agreement.init(privateKey)
        agreement.doPhase(publicKey, true)
        return agreement.generateSecret("AES")
    }

    fun sign(data: ByteArray, privateKeyBytes: ByteArray, algorithm: String = "Ed25519"): ByteArray {
        val keyFactory = KeyFactory.getInstance(algorithm)
        val spec = PKCS8EncodedKeySpec(privateKeyBytes)
        val privateKey = keyFactory.generatePrivate(spec)

        val signature = java.security.Signature.getInstance(algorithm)
        signature.initSign(privateKey)
        signature.update(data)
        return signature.sign()
    }

    fun verify(data: ByteArray, signature: ByteArray, publicKeyBytes: ByteArray, algorithm: String = "Ed25519"): Boolean {
        val keyFactory = KeyFactory.getInstance(algorithm)
        val spec = X509EncodedKeySpec(publicKeyBytes)
        val publicKey = keyFactory.generatePublic(spec)

        val sig = java.security.Signature.getInstance(algorithm)
        sig.initVerify(publicKey)
        sig.update(data)
        return sig.verify(signature)
    }

    fun hash(data: ByteArray, algorithm: String = "SHA-256"): ByteArray {
        return MessageDigest.getInstance(algorithm).digest(data)
    }

    fun hmac(data: ByteArray, key: ByteArray, algorithm: String = "HmacSHA256"): ByteArray {
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(key, algorithm))
        return mac.doFinal(data)
    }

    fun hkdf(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int, hash: String = "SHA-256"): ByteArray {
        val prk = if (salt != null) hmac(ikm, salt, "Hmac${hash}") else hmac(ikm, ByteArray(MessageDigest.getInstance(hash).digestLength), "Hmac${hash}")

        val blocks = (length + MessageDigest.getInstance(hash).digestLength - 1) / MessageDigest.getInstance(hash).digestLength
        val okm = ByteArray(length)
        var t = ByteArray(0)

        for (i in 1..blocks) {
            val mac = Mac.getInstance("Hmac${hash}")
            mac.init(SecretKeySpec(prk, "Hmac${hash}"))
            mac.update(t)
            mac.update(info)
            mac.update(i.toByte())
            t = mac.doFinal()
            val offset = (i - 1) * MessageDigest.getInstance(hash).digestLength
            val copyLen = minOf(t.size, length - offset)
            System.arraycopy(t, 0, okm, offset, copyLen)
        }

        return okm
    }

    fun generateRandom(bytes: Int): ByteArray {
        val result = ByteArray(bytes)
        secureRandom.nextBytes(result)
        return result
    }

    fun generatePasswordHash(password: String, salt: ByteArray? = null): Pair<ByteArray, ByteArray> {
        val actualSalt = salt ?: generateRandom(config.saltSize)
        val spec = PBEKeySpec(password.toCharArray(), actualSalt, config.pbkdf2Iterations, config.keySize)
        val factory = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val hash = factory.generateSecret(spec).encoded
        return hash to actualSalt
    }

    fun verifyPasswordHash(password: String, hash: ByteArray, salt: ByteArray): Boolean {
        val (computedHash, _) = generatePasswordHash(password, salt)
        return MessageDigest.isEqual(computedHash, hash)
    }

    fun storeSecure(key: String, value: String) {
        val encrypted = encrypt(value, "storage_$key")
        val file = File(context.filesDir, "secure_$key.enc")
        file.writeText(encrypted)
    }

    fun retrieveSecure(key: String): String? {
        val file = File(context.filesDir, "secure_$key.enc")
        if (!file.exists()) return null
        val encrypted = file.readText()
        return try {
            decrypt(encrypted, "storage_$key")
        } catch (e: Exception) {
            null
        }
    }

    fun deleteSecure(key: String) {
        File(context.filesDir, "secure_$key.enc").delete()
    }

    fun clearAllSecure() {
        context.filesDir.listFiles()?.filter { it.name.startsWith("secure_") && it.name.endsWith(".enc") }?.forEach { it.delete() }
        keyCache.clear()
    }

    private fun deriveKey(context: String): SecretKey {
        return keyCache.computeIfAbsent(context) { ctx ->
            val combined = "RedTeam_$ctx".toByteArray(StandardCharsets.UTF_8)
            val hash = MessageDigest.getInstance("SHA-256").digest(combined)
            SecretKeySpec(hash, "AES")
        }
    }
}
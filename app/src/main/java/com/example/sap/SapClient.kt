package com.example.sap

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

internal class SapException(message: String) : IOException(message)

internal object Wire {
    fun u16(value: Int): ByteArray = byteArrayOf((value ushr 8).toByte(), value.toByte())

    fun u32(value: Int): ByteArray = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(value).array()

    fun u64(value: Long): ByteArray = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array()

    fun blob(data: ByteArray): ByteArray = u16(data.size) + data

    fun header(frameType: Int, payloadLength: Int): ByteArray =
        u16(SapProtocol.SAP_VERSION) + byteArrayOf(frameType.toByte(), 0) + u32(payloadLength)

    fun sha256(vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        parts.forEach { digest.update(it) }
        return digest.digest()
    }

    fun hashFrame(previous: ByteArray, frameType: Int, payload: ByteArray): ByteArray =
        sha256(previous, header(frameType, payload.size), payload)

    fun hex(data: ByteArray): String =
        data.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    fun unhex(text: String): ByteArray {
        val cleaned = text.trim().lowercase().replace(" ", "").replace(":", "")
        require(cleaned.length % 2 == 0) { "hex string must have an even length" }
        return cleaned.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }
}

internal class Reader(private val data: ByteArray) {
    private var offset = 0

    fun u8(): Int {
        check(offset + 1 <= data.size) { "truncated u8" }
        return data[offset++].toInt() and 0xFF
    }

    fun u16(): Int {
        check(offset + 2 <= data.size) { "truncated u16" }
        val value = (data[offset].toInt() and 0xFF) shl 8 or (data[offset + 1].toInt() and 0xFF)
        offset += 2
        return value
    }

    fun u32(): Int {
        check(offset + 4 <= data.size) { "truncated u32" }
        val value = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.BIG_ENDIAN).int
        offset += 4
        return value
    }

    fun u64(): Long {
        check(offset + 8 <= data.size) { "truncated u64" }
        val value = ByteBuffer.wrap(data, offset, 8).order(ByteOrder.BIG_ENDIAN).long
        offset += 8
        return value
    }

    fun bytes(count: Int): ByteArray {
        check(count >= 0 && offset + count <= data.size) { "truncated bytes" }
        val value = data.copyOfRange(offset, offset + count)
        offset += count
        return value
    }

    fun blob(): ByteArray = bytes(u16())

    fun requireDone() {
        check(offset == data.size) { "trailing bytes" }
    }
}

internal data class Frame(
    val version: Int,
    val type: Int,
    val flags: Int,
    val payload: ByteArray,
    val tag: ByteArray? = null,
    val sessionId: ByteArray = ByteArray(0),
    val counter: Long = 0,
    val timestamp: Long = 0
) {
    val header: ByteArray get() = Wire.header(type, payload.size)
    val encryptedPrefix: ByteArray get() = sessionId + Wire.u64(counter) + Wire.u64(timestamp)
    val aad: ByteArray get() = header + encryptedPrefix

    fun encode(): ByteArray =
        if (tag == null) header + payload else header + encryptedPrefix + payload + tag
}

class SapClient private constructor(
    private val context: Context,
    private val enrollHost: String,
    private val enrollPort: Int
) {
    private val tag = "SapClient"
    private val prefs: SharedPreferences = context.getSharedPreferences("sap_client", Context.MODE_PRIVATE)
    private val random = SecureRandom()

    private var socket: Socket? = null
    private var dataIn: DataInputStream? = null
    private var dataOut: DataOutputStream? = null

    private var appPrivateKey: ByteArray? = null
    private var appPublicKey: ByteArray? = null
    private var appInstanceId: ByteArray? = null
    private var dataHost: String? = null
    private var dataPort: Int = 0

    private var serverToClientKey: ByteArray? = null
    private var clientToServerKey: ByteArray? = null
    private var sessionId: ByteArray? = null
    private var clientCounter: Long = 0

    private var serverPublicKey: ByteArray? = null

    var lastError: String = ""
        private set

    init {
        val storedId = prefs.getString("app_instance_id", null)
        if (!storedId.isNullOrEmpty()) {
            try {
                appInstanceId = Wire.unhex(storedId)
            } catch (e: Exception) {
                Log.w(tag, "Bad stored app_instance_id", e)
            }
        }
        val storedEndpoint = prefs.getString("data_endpoint", null)
        if (!storedEndpoint.isNullOrEmpty()) {
            try {
                val parsed = SapProtocol.parseEndpoint(storedEndpoint)
                dataHost = parsed.first
                dataPort = parsed.second
            } catch (e: Exception) {
                Log.w(tag, "Bad stored data_endpoint", e)
            }
        }
    }

    fun setServerPublicKey(key: ByteArray) {
        require(key.size == 32) { "server public key must be 32 bytes" }
        serverPublicKey = key.copyOf()
    }

    fun hasIdentity(): Boolean = appPrivateKey != null && appPublicKey != null

    fun getAppPublicKeyHex(): String? = appPublicKey?.let { Wire.hex(it) }

    fun getAppInstanceIdHex(): String? = appInstanceId?.let { Wire.hex(it) }

    fun getDataEndpoint(): String? = dataHost?.let { "$it:$dataPort" }

    /** Loads the long-term app key from protected storage, generating it on first use. */
    fun ensureAppKey(): Boolean {
        return try {
            if (appPrivateKey == null) {
                val stored = prefs.getString("app_key_wrapped", null)
                if (stored != null) {
                    try {
                        appPrivateKey = unwrapKey(Base64.decode(stored, Base64.DEFAULT))
                    } catch (e: Exception) {
                        Log.w(tag, "Could not unwrap stored app key; generating a new one", e)
                    }
                }
                if (appPrivateKey == null) {
                    val generated = SapCrypto.generateEd25519KeyPair(random)
                    appPrivateKey = generated.first
                    appPublicKey = generated.second
                    prefs.edit()
                        .putString(
                            "app_key_wrapped",
                            Base64.encodeToString(wrapKey(generated.first), Base64.DEFAULT)
                        )
                        .apply()
                } else {
                    appPublicKey = SapCrypto.ed25519PublicFromPrivate(appPrivateKey!!)
                }
            }
            lastError = ""
            true
        } catch (e: Exception) {
            fail("Could not prepare app key", e)
            false
        }
    }

    /** TLS is used only for enrollment; the data plane is plain TCP. */
    private fun connect(host: String, port: Int, useTls: Boolean): Boolean {
        return try {
            close()
            val raw = Socket(host, port)
            raw.soTimeout = SOCKET_TIMEOUT_MS
            socket = if (useTls) {
                val trustAll = object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
                    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                }
                val sslContext = SSLContext.getInstance("TLSv1.3")
                sslContext.init(null, arrayOf<javax.net.ssl.TrustManager>(trustAll), random)
                val ssl = sslContext.socketFactory.createSocket(raw, host, port, true) as SSLSocket
                ssl.enabledProtocols = arrayOf("TLSv1.3")
                ssl.startHandshake()
                ssl
            } else {
                raw
            }
            socket!!.soTimeout = SOCKET_TIMEOUT_MS
            dataIn = DataInputStream(socket!!.getInputStream())
            dataOut = DataOutputStream(socket!!.getOutputStream())
            lastError = ""
            true
        } catch (e: Exception) {
            fail("Connection failed", e)
            close()
            false
        }
    }

    fun close() {
        try { dataIn?.close() } catch (_: Exception) { }
        try { dataOut?.close() } catch (_: Exception) { }
        try { socket?.close() } catch (_: Exception) { }
        dataIn = null
        dataOut = null
        socket = null
    }

    // ------------------------------------------------------------------
    // SAP-E/1 enrollment
    // ------------------------------------------------------------------

    fun enroll(tokenText: String): String? {
        return try {
            if (!tokenText.startsWith(SapProtocol.TOKEN_PREFIX)) {
                throw SapException("token must start with ${SapProtocol.TOKEN_PREFIX}")
            }
            val encoded = tokenText.substring(SapProtocol.TOKEN_PREFIX.length)
            val decoded = Base64.decode(encoded, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
            if (decoded.size != 48) throw SapException("token must decode to 48 bytes")
            val authProof = decoded.copyOf()

            if (!ensureAppKey()) return null
            val serverKey = serverPublicKey ?: throw SapException("server public key is not set")
            if (!connect(enrollHost, enrollPort, useTls = true)) return null

            val helloPayload = buildEnrollHello(authProof)
            sendFrame(Frame(SapProtocol.SAP_VERSION, SapProtocol.FRAME_ENROLL_HELLO, 0, helloPayload))

            val challengeFrame = readFrame() ?: return null
            if (checkErrorFrame(challengeFrame)) return null
            if (challengeFrame.type != SapProtocol.FRAME_ENROLL_CHALLENGE) {
                throw SapException("expected EnrollChallenge")
            }
            val challenge = parseEnrollChallenge(challengeFrame.payload)

            val eh1 = Wire.hashFrame(
                SapProtocol.EH_TRANSCRIPT_SEED.toByteArray(Charsets.UTF_8),
                SapProtocol.FRAME_ENROLL_HELLO,
                helloPayload
            )
            val ehChallenge = Wire.sha256(
                eh1,
                SapProtocol.EH_CHALLENGE_CONTEXT.toByteArray(Charsets.UTF_8),
                challenge.fieldsWithoutSignature()
            )
            val challengeSigned = SapProtocol.EH_SERVER_AUTH_LABEL.toByteArray(Charsets.UTF_8) + ehChallenge
            if (!SapCrypto.ed25519Verify(serverKey, challenge.signature, challengeSigned)) {
                throw SapException("bad EnrollChallenge signature")
            }
            val eh2 = Wire.sha256(
                ehChallenge,
                SapProtocol.EH_SERVER_SIG_LABEL.toByteArray(Charsets.UTF_8),
                challenge.signature
            )

            val proofSignature = SapCrypto.ed25519Sign(
                appPrivateKey!!,
                SapProtocol.EH_CLIENT_PROOF_LABEL.toByteArray(Charsets.UTF_8) + eh2
            )
            val proofPayload = challenge.enrollmentId + proofSignature + Wire.blob(ByteArray(0))
            sendFrame(Frame(SapProtocol.SAP_VERSION, SapProtocol.FRAME_ENROLL_PROOF, 0, proofPayload))

            val eh3 = Wire.hashFrame(eh2, SapProtocol.FRAME_ENROLL_PROOF, proofPayload)

            val responseFrame = readFrame() ?: return null
            if (checkErrorFrame(responseFrame)) return null
            if (responseFrame.type != SapProtocol.FRAME_ENROLL_RESPONSE) {
                throw SapException("expected EnrollResponse")
            }
            val response = parseEnrollResponse(responseFrame.payload)
            val responseSigned = SapProtocol.EH_RESPONSE_LABEL.toByteArray(Charsets.UTF_8) +
                eh3 + response.fieldsWithoutSignature()
            if (!SapCrypto.ed25519Verify(serverKey, response.signature, responseSigned)) {
                throw SapException("bad EnrollResponse signature")
            }
            if (response.status != 0) throw SapException("enrollment rejected (status ${response.status})")
            if (!contentEquals(response.appPublicHash, Wire.sha256(appPublicKey!!))) {
                throw SapException("app public key mismatch in response")
            }
            if (response.serverKeyId != SapProtocol.SERVER_KEY_ID) {
                throw SapException("server key id mismatch")
            }
            val endpoint = SapProtocol.parseDataEndpoint(response.config)
                ?: throw SapException("enrollment config has no data_endpoint")
            dataHost = endpoint.first
            dataPort = endpoint.second

            appInstanceId = response.appInstanceId.copyOf()
            prefs.edit()
                .putString("app_instance_id", Wire.hex(appInstanceId!!))
                .putString("data_endpoint", "$dataHost:$dataPort")
                .apply()
            lastError = ""
            return Wire.hex(appInstanceId!!)
        } catch (e: Exception) {
            fail("Enrollment failed", e)
            null
        } finally {
            close()
        }
    }

    // ------------------------------------------------------------------
    // SAP/1 handshake
    // ------------------------------------------------------------------

    fun handshake(): Boolean {
        return try {
            if (!ensureAppKey()) return false
            val instanceId = appInstanceId ?: throw SapException("not enrolled")
            val serverKey = serverPublicKey ?: throw SapException("server public key is not set")
            val host = dataHost ?: throw SapException("no data endpoint stored; enroll first")
            if (!connect(host, dataPort, useTls = false)) return false

            val ephemeralPrivate = SapCrypto.generateX25519KeyPair(random)
            val clientNonce = random.generateSeed(16)
            val helloPayload = buildClientHello(instanceId, ephemeralPrivate.second, clientNonce)
            sendFrame(Frame(SapProtocol.SAP_VERSION, SapProtocol.FRAME_CLIENT_HELLO, 0, helloPayload))

            val th1 = Wire.hashFrame(
                SapProtocol.SAP_TRANSCRIPT_SEED.toByteArray(Charsets.UTF_8),
                SapProtocol.FRAME_CLIENT_HELLO,
                helloPayload
            )

            val serverHelloFrame = readFrame() ?: return false
            if (checkErrorFrame(serverHelloFrame)) return false
            if (serverHelloFrame.type != SapProtocol.FRAME_SERVER_HELLO) {
                throw SapException("expected ServerHello")
            }
            val serverHello = parseServerHello(serverHelloFrame.payload)
            if (serverHello.version != SapProtocol.SAP_VERSION ||
                serverHello.suite != SapProtocol.SUITE_X25519_ED25519
            ) {
                throw SapException("unsupported ServerHello parameters")
            }

            val thServerHello = Wire.sha256(
                th1,
                SapProtocol.SAP_SERVER_HELLO_CONTEXT.toByteArray(Charsets.UTF_8),
                serverHello.fieldsWithoutSignature()
            )
            val serverHelloSigned = SapProtocol.SAP_SERVER_AUTH_LABEL.toByteArray(Charsets.UTF_8) + thServerHello
            if (!SapCrypto.ed25519Verify(serverKey, serverHello.signature, serverHelloSigned)) {
                throw SapException("bad ServerHello signature")
            }
            val th2 = Wire.sha256(
                thServerHello,
                SapProtocol.SAP_SERVER_SIG_LABEL.toByteArray(Charsets.UTF_8),
                serverHello.signature
            )

            val authSignature = SapCrypto.ed25519Sign(
                appPrivateKey!!,
                SapProtocol.SAP_CLIENT_AUTH_LABEL.toByteArray(Charsets.UTF_8) + th2
            )
            val authPayload = instanceId + authSignature + Wire.blob(ByteArray(0))
            sendFrame(Frame(SapProtocol.SAP_VERSION, SapProtocol.FRAME_CLIENT_AUTH, 0, authPayload))

            val th3 = Wire.hashFrame(th2, SapProtocol.FRAME_CLIENT_AUTH, authPayload)

            val shared = SapCrypto.x25519Agree(ephemeralPrivate.first, serverHello.ephemeralPublic)
            val prk = SapCrypto.hkdfExtract(clientNonce + serverHello.nonce, shared)
            val derivedClientKey = SapCrypto.hkdfExpand(prk, "SAP/1 c2s".toByteArray(Charsets.UTF_8) + th3, 32)
            val derivedServerKey = SapCrypto.hkdfExpand(prk, "SAP/1 s2c".toByteArray(Charsets.UTF_8) + th3, 32)
            val clientFinishedKey = SapCrypto.hkdfExpand(prk, "SAP/1 fin_c".toByteArray(Charsets.UTF_8) + th3, 32)
            val serverFinishedKey = SapCrypto.hkdfExpand(prk, "SAP/1 fin_s".toByteArray(Charsets.UTF_8) + th3, 32)

            val finishedFrame = readFrame() ?: return false
            if (checkErrorFrame(finishedFrame)) return false
            if (finishedFrame.type != SapProtocol.FRAME_SERVER_FINISHED) {
                throw SapException("expected ServerFinished")
            }
            val expectedServerFinished = SapCrypto.hmacSha256(
                serverFinishedKey,
                SapProtocol.SAP_SERVER_FINISHED_LABEL.toByteArray(Charsets.UTF_8) + th3
            )
            if (!contentEquals(finishedFrame.payload, expectedServerFinished)) {
                throw SapException("bad ServerFinished")
            }

            val clientFinished = SapCrypto.hmacSha256(
                clientFinishedKey,
                SapProtocol.SAP_CLIENT_FINISHED_LABEL.toByteArray(Charsets.UTF_8) + th3
            )
            sendFrame(Frame(SapProtocol.SAP_VERSION, SapProtocol.FRAME_CLIENT_FINISHED, 0, clientFinished))

            clientToServerKey = derivedClientKey
            serverToClientKey = derivedServerKey
            sessionId = serverHello.sessionId.copyOf()
            clientCounter = 0
            lastError = ""
            true
        } catch (e: Exception) {
            fail("Handshake failed", e)
            close()
            false
        }
    }

    // ------------------------------------------------------------------
    // Data plane
    // ------------------------------------------------------------------

    fun sendReading(sensorId: ByteArray, valueCelsius: Double): Boolean {
        return try {
            val key = clientToServerKey ?: throw SapException("no active session")
            val sid = sessionId ?: throw SapException("no active session")
            if (sensorId.size != 16) throw SapException("sensor id must be 16 bytes")

            val reading = sensorId +
                random.generateSeed(16) +
                Wire.u64(System.currentTimeMillis()) +
                byteArrayOf(
                    SapProtocol.VALUE_F64.toByte(),
                    1, // unit: Celsius
                    1, // quality: good
                    0  // flags
                ) +
                ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putDouble(valueCelsius).array()

            val plaintext = random.generateSeed(16) +
                Wire.u16(1) +
                Wire.u16(0) +
                reading

            val counter = clientCounter
            val timestamp = System.currentTimeMillis()
            val header = Wire.header(SapProtocol.FRAME_DATA, plaintext.size)
            val nonce = SapProtocol.CLIENT_TO_SERVER + Wire.u64(counter)
            val aad = header + sid + Wire.u64(counter) + Wire.u64(timestamp)
            val combined = SapCrypto.chacha20Poly1305Encrypt(key, nonce, aad, plaintext)
            val frame = Frame(
                SapProtocol.SAP_VERSION,
                SapProtocol.FRAME_DATA,
                0,
                combined.copyOfRange(0, combined.size - 16),
                combined.copyOfRange(combined.size - 16, combined.size),
                sid,
                counter,
                timestamp
            )
            sendFrame(frame)

            val ackFrame = readFrame() ?: return false
            if (checkErrorFrame(ackFrame)) return false
            if (ackFrame.type != SapProtocol.FRAME_ACK) throw SapException("expected ACK")
            val ackKey = serverToClientKey ?: throw SapException("no active session")
            val ackPlaintext = SapCrypto.chacha20Poly1305Decrypt(
                ackKey,
                SapProtocol.SERVER_TO_CLIENT + Wire.u64(ackFrame.counter),
                ackFrame.aad,
                ackFrame.payload + (ackFrame.tag ?: throw SapException("ACK has no tag"))
            )
            val ackCounter = ByteBuffer.wrap(ackPlaintext).order(ByteOrder.BIG_ENDIAN).long
            if (ackCounter != counter) throw SapException("ACK counter mismatch")
            clientCounter++
            lastError = ""
            true
        } catch (e: Exception) {
            fail("Send failed", e)
            false
        }
    }

    // ------------------------------------------------------------------
    // Framing
    // ------------------------------------------------------------------

    private fun sendFrame(frame: Frame) {
        dataOut?.write(frame.encode()) ?: throw SapException("not connected")
        dataOut?.flush()
    }

    private fun readFrame(): Frame? {
        return try {
            val header = readExactly(8)
            val version = (header[0].toInt() and 0xFF) shl 8 or (header[1].toInt() and 0xFF)
            val type = header[2].toInt() and 0xFF
            val flags = header[3].toInt() and 0xFF
            val length = (header[4].toInt() and 0xFF) shl 24 or
                (header[5].toInt() and 0xFF) shl 16 or
                (header[6].toInt() and 0xFF) shl 8 or
                (header[7].toInt() and 0xFF)
            val maxLength = when (type) {
                SapProtocol.FRAME_DATA, SapProtocol.FRAME_ACK, SapProtocol.FRAME_CLOSE -> SapProtocol.DATA_MAX
                SapProtocol.FRAME_ENROLL_HELLO, SapProtocol.FRAME_ENROLL_CHALLENGE,
                SapProtocol.FRAME_ENROLL_PROOF, SapProtocol.FRAME_ENROLL_RESPONSE -> SapProtocol.ENROLL_MAX
                else -> SapProtocol.HANDSHAKE_MAX
            }
            if (flags != 0) throw SapException("non-zero frame flags")
            if (length > maxLength) throw SapException("oversized frame")

            var sessionId = ByteArray(0)
            var counter = 0L
            var timestamp = 0L
            if (type in encryptedTypes) {
                sessionId = readExactly(16)
                counter = ByteBuffer.wrap(readExactly(8)).order(ByteOrder.BIG_ENDIAN).long
                timestamp = ByteBuffer.wrap(readExactly(8)).order(ByteOrder.BIG_ENDIAN).long
            }
            val payload = readExactly(length)
            val frameTag = if (type in encryptedTypes) readExactly(16) else null
            Frame(version, type, flags, payload, frameTag, sessionId, counter, timestamp)
        } catch (e: Exception) {
            fail("Could not read frame", e)
            null
        }
    }

    private fun readExactly(count: Int): ByteArray {
        val out = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = dataIn!!.read(out, offset, count - offset)
            if (read < 0) throw EOFException("connection closed")
            offset += read
        }
        return out
    }

    private fun checkErrorFrame(frame: Frame): Boolean {
        if (frame.type != SapProtocol.FRAME_ERROR) return false
        val reader = Reader(frame.payload)
        val code = reader.u16()
        val message = String(reader.blob(), Charsets.UTF_8)
        lastError = "server error 0x%04x: %s".format(code, message)
        Log.e(tag, lastError)
        return true
    }

    private val encryptedTypes = setOf(
        SapProtocol.FRAME_DATA,
        SapProtocol.FRAME_ACK,
        SapProtocol.FRAME_CLOSE
    )

    // ------------------------------------------------------------------
    // Message construction / parsing
    // ------------------------------------------------------------------

    private fun buildEnrollHello(authProof: ByteArray): ByteArray {
        val appPublic = appPublicKey ?: throw SapException("no app key")
        return Wire.u16(SapProtocol.ENROLL_VERSION) +
            byteArrayOf(SapProtocol.AUTH_ENROLLMENT_TOKEN.toByte()) +
            Wire.u16(SapProtocol.SUITE_X25519_ED25519) +
            Wire.blob(appPublic) +
            Wire.u16(1) + Wire.u16(0) + Wire.u16(0) +
            Wire.u64(System.currentTimeMillis()) +
            random.generateSeed(16) +
            Wire.blob(authProof) +
            Wire.blob(ByteArray(0)) +
            Wire.blob(ByteArray(0))
    }

    private data class EnrollChallenge(
        val version: Int,
        val enrollmentId: ByteArray,
        val serverNonce: ByteArray,
        val timestamp: Long,
        val serverKeyId: Int,
        val signature: ByteArray,
        val extensions: ByteArray
    ) {
        fun fieldsWithoutSignature(): ByteArray =
            Wire.u16(version) + enrollmentId + serverNonce + Wire.u64(timestamp) +
                Wire.u16(serverKeyId) + Wire.blob(extensions)
    }

    private fun parseEnrollChallenge(data: ByteArray): EnrollChallenge {
        val reader = Reader(data)
        val version = reader.u16()
        val enrollmentId = reader.bytes(16)
        val serverNonce = reader.bytes(16)
        val timestamp = reader.u64()
        val serverKeyId = reader.u16()
        val signature = reader.bytes(64)
        val extensions = reader.blob()
        reader.requireDone()
        return EnrollChallenge(version, enrollmentId, serverNonce, timestamp, serverKeyId, signature, extensions)
    }

    private data class EnrollResponse(
        val version: Int,
        val enrollmentId: ByteArray,
        val status: Int,
        val appInstanceId: ByteArray,
        val userRef: ByteArray,
        val keySuite: Int,
        val appPublicHash: ByteArray,
        val serverKeyId: Int,
        val issuedAt: Long,
        val config: ByteArray,
        val signature: ByteArray,
        val extensions: ByteArray
    ) {
        fun fieldsWithoutSignature(): ByteArray =
            Wire.u16(version) + enrollmentId + byteArrayOf(status.toByte()) +
                appInstanceId + userRef + Wire.u16(keySuite) + appPublicHash +
                Wire.u16(serverKeyId) + Wire.u64(issuedAt) + Wire.blob(config) + Wire.blob(extensions)
    }

    private fun parseEnrollResponse(data: ByteArray): EnrollResponse {
        val reader = Reader(data)
        val version = reader.u16()
        val enrollmentId = reader.bytes(16)
        val status = reader.u8()
        val appInstanceId = reader.bytes(16)
        val userRef = reader.bytes(16)
        val keySuite = reader.u16()
        val appPublicHash = reader.bytes(32)
        val serverKeyId = reader.u16()
        val issuedAt = reader.u64()
        val config = reader.blob()
        val signature = reader.bytes(64)
        val extensions = reader.blob()
        reader.requireDone()
        return EnrollResponse(
            version, enrollmentId, status, appInstanceId, userRef, keySuite,
            appPublicHash, serverKeyId, issuedAt, config, signature, extensions
        )
    }

    private fun buildClientHello(
        appInstanceId: ByteArray,
        ephemeralPublic: ByteArray,
        clientNonce: ByteArray
    ): ByteArray =
        Wire.u16(SapProtocol.SAP_VERSION) +
            appInstanceId +
            Wire.u16(1) + Wire.u16(0) + Wire.u16(0) +
            Wire.u64(System.currentTimeMillis()) +
            clientNonce +
            ephemeralPublic +
            byteArrayOf(1) +
            Wire.u16(SapProtocol.SUITE_X25519_ED25519) +
            Wire.blob(ByteArray(0))

    private data class ServerHello(
        val version: Int,
        val sessionId: ByteArray,
        val suite: Int,
        val timestamp: Long,
        val nonce: ByteArray,
        val ephemeralPublic: ByteArray,
        val serverKeyId: Int,
        val signature: ByteArray,
        val extensions: ByteArray
    ) {
        fun fieldsWithoutSignature(): ByteArray =
            Wire.u16(version) + sessionId + Wire.u16(suite) + Wire.u64(timestamp) +
                nonce + ephemeralPublic + Wire.u16(serverKeyId) + Wire.blob(extensions)
    }

    private fun parseServerHello(data: ByteArray): ServerHello {
        val reader = Reader(data)
        val version = reader.u16()
        val sessionId = reader.bytes(16)
        val suite = reader.u16()
        val timestamp = reader.u64()
        val nonce = reader.bytes(16)
        val ephemeralPublic = reader.bytes(32)
        val serverKeyId = reader.u16()
        val signature = reader.bytes(64)
        val extensions = reader.blob()
        reader.requireDone()
        return ServerHello(
            version, sessionId, suite, timestamp, nonce, ephemeralPublic,
            serverKeyId, signature, extensions
        )
    }

    // ------------------------------------------------------------------
    // Protected storage for the long-term key
    // ------------------------------------------------------------------

    private fun wrapKey(raw: ByteArray): ByteArray {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!keyStore.containsAlias(KEY_WRAP_ALIAS)) {
            val generator = javax.crypto.KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                "AndroidKeyStore"
            )
            generator.init(
                KeyGenParameterSpec.Builder(
                    KEY_WRAP_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build()
            )
            generator.generateKey()
        }
        val entry = keyStore.getEntry(KEY_WRAP_ALIAS, null) as KeyStore.SecretKeyEntry
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, entry.secretKey)
        return cipher.iv + cipher.doFinal(raw)
    }

    private fun unwrapKey(wrapped: ByteArray): ByteArray {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val entry = keyStore.getEntry(KEY_WRAP_ALIAS, null) as KeyStore.SecretKeyEntry
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            entry.secretKey,
            GCMParameterSpec(128, wrapped.copyOfRange(0, 12))
        )
        return cipher.doFinal(wrapped.copyOfRange(12, wrapped.size))
    }

    private fun contentEquals(a: ByteArray, b: ByteArray): Boolean =
        a.size == b.size && a.indices.all { a[it] == b[it] }

    private fun fail(message: String, cause: Exception) {
        lastError = when {
            cause.message.isNullOrEmpty() -> message
            else -> "$message: ${cause.message}"
        }
        Log.e(tag, lastError, cause)
    }

    companion object {
        private const val SOCKET_TIMEOUT_MS = 10000
        private const val KEY_WRAP_ALIAS = "sap_app_key_wrap"

        fun create(context: Context, host: String, port: Int): SapClient =
            SapClient(context.applicationContext, host, port)
    }
}

object SapClientFactory {
    private var instance: SapClient? = null

    fun init(context: Context, host: String, port: Int): SapClient {
        instance = SapClient.create(context, host, port)
        return instance!!
    }

    fun get(): SapClient = instance ?: throw IllegalStateException("SapClientFactory not initialized")
}

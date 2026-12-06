package com.example.sap

object SapProtocol {
    const val SAP_VERSION: Int = 0x0001
    const val ENROLL_VERSION: Int = 0x0001
    const val SUITE_X25519_ED25519: Int = 0x0001

    const val FRAME_CLIENT_HELLO: Int = 0x01
    const val FRAME_SERVER_HELLO: Int = 0x02
    const val FRAME_CLIENT_AUTH: Int = 0x03
    const val FRAME_SERVER_FINISHED: Int = 0x04
    const val FRAME_CLIENT_FINISHED: Int = 0x05
    const val FRAME_DATA: Int = 0x10
    const val FRAME_ACK: Int = 0x11
    const val FRAME_CLOSE: Int = 0x13
    const val FRAME_ERROR: Int = 0x7F

    const val FRAME_ENROLL_HELLO: Int = 0x20
    const val FRAME_ENROLL_CHALLENGE: Int = 0x21
    const val FRAME_ENROLL_PROOF: Int = 0x22
    const val FRAME_ENROLL_RESPONSE: Int = 0x23

    const val AUTH_ENROLLMENT_TOKEN: Int = 0x02

    const val VALUE_F64: Int = 1
    const val VALUE_I64: Int = 2
    const val VALUE_BOOL: Int = 3

    const val HANDSHAKE_MAX: Int = 4096
    const val DATA_MAX: Int = 65536
    const val ENROLL_MAX: Int = 8192
    const val SERVER_KEY_ID: Int = 0x0001

    val CLIENT_TO_SERVER: ByteArray = byteArrayOf(0, 0, 0, 0)
    val SERVER_TO_CLIENT: ByteArray = byteArrayOf(1, 1, 1, 1)

    const val SAP_TRANSCRIPT_SEED: String = "SAP/1 transcript"
    const val SAP_SERVER_AUTH_LABEL: String = "SAP/1 server auth"
    const val SAP_SERVER_SIG_LABEL: String = "SAP/1 ServerHello signature"
    const val SAP_CLIENT_AUTH_LABEL: String = "SAP/1 client auth"
    const val SAP_SERVER_FINISHED_LABEL: String = "SAP/1 server finished"
    const val SAP_CLIENT_FINISHED_LABEL: String = "SAP/1 client finished"
    const val SAP_SERVER_HELLO_CONTEXT: String = "SAP/1 ServerHello"

    const val EH_TRANSCRIPT_SEED: String = "SAP-E/1 transcript"
    const val EH_SERVER_AUTH_LABEL: String = "SAP-E/1 server auth"
    const val EH_SERVER_SIG_LABEL: String = "SAP-E/1 challenge signature"
    const val EH_CLIENT_PROOF_LABEL: String = "SAP-E/1 client proof"
    const val EH_RESPONSE_LABEL: String = "SAP-E/1 response"
    const val EH_CHALLENGE_CONTEXT: String = "SAP-E/1 EnrollChallenge"

    const val TOKEN_PREFIX: String = "sape1_"

    const val CONFIG_DATA_ENDPOINT: Int = 0x0001
    const val CONFIG_REQUIRED_MASK: Int = 0x8000

    /** Parses a UTF-8 `host:port` endpoint string. */
    fun parseEndpoint(value: String): Pair<String, Int> {
        val separator = value.lastIndexOf(':')
        if (separator <= 0) throw IllegalArgumentException("bad data endpoint")
        val host = value.substring(0, separator)
        val port = value.substring(separator + 1).toIntOrNull()
            ?: throw IllegalArgumentException("bad data endpoint port")
        if (port !in 1..65535) throw IllegalArgumentException("data endpoint port out of range")
        return host to port
    }

    /** Extracts the signed data endpoint from enrollment configuration TLVs. */
    fun parseDataEndpoint(config: ByteArray): Pair<String, Int>? {
        var offset = 0
        while (offset + 4 <= config.size) {
            val key = ((config[offset].toInt() and 0xFF) shl 8) or
                (config[offset + 1].toInt() and 0xFF)
            val length = ((config[offset + 2].toInt() and 0xFF) shl 8) or
                (config[offset + 3].toInt() and 0xFF)
            offset += 4
            if (offset + length > config.size) throw IllegalArgumentException("truncated config entry")
            val value = config.copyOfRange(offset, offset + length)
            offset += length
            if (key and CONFIG_REQUIRED_MASK != 0) {
                throw IllegalArgumentException("unsupported required config key")
            }
            if (key != CONFIG_DATA_ENDPOINT) continue

            return parseEndpoint(String(value, Charsets.UTF_8))
        }
        return null
    }
}

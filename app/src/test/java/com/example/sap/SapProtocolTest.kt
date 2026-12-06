package com.example.sap

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test

class SapProtocolTest {

    @Test
    fun parsesEndpointHostAndPort() {
        assertEquals("10.0.2.2" to 8444, SapProtocol.parseEndpoint("10.0.2.2:8444"))
        assertEquals("example.com" to 443, SapProtocol.parseEndpoint("example.com:443"))
    }

    @Test
    fun rejectsInvalidEndpoints() {
        listOf("10.0.2.2", ":8444", "10.0.2.2:0", "10.0.2.2:70000", "10.0.2.2:abc")
            .forEach { value ->
                try {
                    SapProtocol.parseEndpoint(value)
                    fail("accepted invalid endpoint: $value")
                } catch (expected: IllegalArgumentException) {
                    // expected
                }
            }
    }

    @Test
    fun findsDataEndpointInSignedConfigTlvs() {
        val config = tlv(0x0002, byteArrayOf(0, 1, 0, 0)) +
            tlv(0x0001, "10.0.2.2:8444".toByteArray(Charsets.UTF_8)) +
            tlv(0x1234, byteArrayOf(7))

        assertEquals("10.0.2.2" to 8444, SapProtocol.parseDataEndpoint(config))
    }

    @Test
    fun returnsNullWhenDataEndpointIsAbsent() {
        assertNull(SapProtocol.parseDataEndpoint(tlv(0x0002, byteArrayOf(0, 1, 0, 0))))
    }

    @Test
    fun rejectsMalformedConfigEntries() {
        val truncated = byteArrayOf(0, 1, 0, 5, 1, 2)
        val requiredUnknown = tlv(0x8001, byteArrayOf(1))
        listOf(truncated, requiredUnknown).forEach { config ->
            try {
                SapProtocol.parseDataEndpoint(config)
                fail("accepted malformed config")
            } catch (expected: IllegalArgumentException) {
                // expected
            }
        }
    }

    private fun tlv(key: Int, value: ByteArray): ByteArray =
        byteArrayOf(
            (key ushr 8).toByte(),
            key.toByte(),
            (value.size ushr 8).toByte(),
            value.size.toByte()
        ) + value
}

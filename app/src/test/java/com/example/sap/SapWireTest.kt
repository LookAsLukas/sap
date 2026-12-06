package com.example.sap

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SapWireTest {

    @Test
    fun encodesFrameHeader() {
        val header = Wire.header(SapProtocol.FRAME_DATA, 5)
        assertBytesEquals(
            byteArrayOf(0x00, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x05),
            header
        )
    }

    @Test
    fun encodesEncryptedFrameAsHeaderPrefixPayloadTag() {
        val payload = byteArrayOf(1, 2, 3)
        val tag = byteArrayOf(9, 8, 7, 6)
        val sessionId = ByteArray(16) { it.toByte() }
        val frame = Frame(
            SapProtocol.SAP_VERSION,
            SapProtocol.FRAME_DATA,
            0,
            payload,
            tag,
            sessionId,
            42L,
            1234L
        )

        val expected = Wire.header(SapProtocol.FRAME_DATA, 3) +
            sessionId + Wire.u64(42L) + Wire.u64(1234L) + payload + tag

        assertBytesEquals(expected, frame.encode())
        assertBytesEquals(frame.encode().copyOfRange(0, 40), frame.aad)
    }

    @Test
    fun readerParsesBigEndianFields() {
        val data = Wire.u16(0x1234) + Wire.u32(0x01020304) + Wire.u64(0x0102030405060708L) +
            Wire.blob(byteArrayOf(7, 8, 9))
        val reader = Reader(data)

        assertEquals(0x1234, reader.u16())
        assertEquals(0x01020304, reader.u32())
        assertEquals(0x0102030405060708L, reader.u64())
        assertBytesEquals(byteArrayOf(7, 8, 9), reader.blob())
        reader.requireDone()
    }

    @Test
    fun readerRejectsTrailingBytes() {
        val reader = Reader(Wire.u16(1) + byteArrayOf(0xAA.toByte()))
        assertEquals(1, reader.u16())
        try {
            reader.requireDone()
            fail("trailing bytes were accepted")
        } catch (expected: IllegalStateException) {
            assertTrue(expected.message?.contains("trailing") == true)
        }
    }

    @Test
    fun hashesFrameHeaderAndPayload() {
        val payload = byteArrayOf(0xDE.toByte(), 0xAD.toByte())
        val expected = Wire.sha256(
            "SAP/1 transcript".toByteArray(Charsets.UTF_8),
            Wire.header(SapProtocol.FRAME_CLIENT_HELLO, payload.size),
            payload
        )
        assertBytesEquals(
            expected,
            Wire.hashFrame(
                "SAP/1 transcript".toByteArray(Charsets.UTF_8),
                SapProtocol.FRAME_CLIENT_HELLO,
                payload
            )
        )
    }

    private fun assertBytesEquals(expected: ByteArray, actual: ByteArray) {
        assertEquals(expected.size, actual.size)
        assertTrue("expected ${expected.hex()}, got ${actual.hex()}", expected.contentEquals(actual))
    }

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }
}

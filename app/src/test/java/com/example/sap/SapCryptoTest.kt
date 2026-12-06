package com.example.sap

import java.security.SecureRandom
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SapCryptoTest {

    private val random = SecureRandom()

    @Test
    fun sha256KnownVector() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            SapCrypto.sha256("abc".toByteArray(Charsets.UTF_8)).hex()
        )
    }

    @Test
    fun hmacSha256KnownVector() {
        val key = ByteArray(20) { 0x0B }
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            SapCrypto.hmacSha256(key, "Hi There".toByteArray(Charsets.UTF_8)).hex()
        )
    }

    @Test
    fun hkdfExtractMatchesPythonCryptography() {
        val salt = ByteArray(16) { it.toByte() }
        val ikm = ByteArray(32) { it.toByte() }
        assertEquals(
            "2bc3faec9f360e81e77086b6e17a9ce8722a4cb3bc0ed90b4d78d37036e43a0f",
            SapCrypto.hkdfExtract(salt, ikm).hex()
        )
    }

    @Test
    fun hkdfExpandMatchesPythonCryptographyForOneAndTwoBlocks() {
        val prk = "2bc3faec9f360e81e77086b6e17a9ce8722a4cb3bc0ed90b4d78d37036e43a0f".hexToBytes()
        val transcript = ByteArray(32) { it.toByte() }
        val info = "SAP/1 c2s".toByteArray(Charsets.UTF_8) + transcript

        assertEquals(
            "89d01ae9f593db483c29c0f9bb33449a87e7039aed9d8e56e5281d16f1069e1f",
            SapCrypto.hkdfExpand(prk, info, 32).hex()
        )
        assertEquals(
            "89d01ae9f593db483c29c0f9bb33449a87e7039aed9d8e56e5281d16f1069e1f" +
                "974d5c7da25476794f6248979c504dd06043220264ceb02b03c40671042d33ec",
            SapCrypto.hkdfExpand(prk, info, 64).hex()
        )
    }

    @Test
    fun ed25519SignVerifyAndRejectTamperedMessage() {
        val (privateKey, publicKey) = SapCrypto.generateEd25519KeyPair(random)
        assertEquals(32, privateKey.size)
        assertEquals(32, publicKey.size)
        assertTrue(
            SapCrypto.ed25519PublicFromPrivate(privateKey).contentEquals(publicKey)
        )

        val message = "SAP-E/1 client proof".toByteArray(Charsets.UTF_8)
        val signature = SapCrypto.ed25519Sign(privateKey, message)
        assertTrue(SapCrypto.ed25519Verify(publicKey, signature, message))

        val tampered = message.copyOf()
        tampered[0] = (tampered[0] + 1).toByte()
        assertFalse(SapCrypto.ed25519Verify(publicKey, signature, tampered))
    }

    @Test
    fun x25519BothSidesDeriveTheSameSecret() {
        val (alicePrivate, alicePublic) = SapCrypto.generateX25519KeyPair(random)
        val (bobPrivate, bobPublic) = SapCrypto.generateX25519KeyPair(random)

        val aliceShared = SapCrypto.x25519Agree(alicePrivate, bobPublic)
        val bobShared = SapCrypto.x25519Agree(bobPrivate, alicePublic)

        assertEquals(32, aliceShared.size)
        assertTrue(aliceShared.contentEquals(bobShared))
    }

    @Test
    fun chacha20Poly1305DecryptsKnownVectorAndRejectsTampering() {
        val key = ByteArray(32) { it.toByte() }
        val nonce = ByteArray(12)
        val aad = ByteArray(31) { it.toByte() }
        val plaintext = (
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip " +
                "for the future, sunscreen would be it."
            ).toByteArray(Charsets.UTF_8)
        val expected = (
            "54d92658c89586b07d057c26ca2d3a4b9ddc969bc1c23d7c989099324959142f" +
                "0128670bf1c90564a7a111424447205ff4d59a3afe323fa868586a065ee07aa22" +
                "c9e54fcc824f7f518cefacf4fe1001b144b1a16219fcac28185b010bdf58d91e" +
                "7da677ee47c7c4be1a158ad39767017b3c9f5e6974e7af1d5a883cb00cc1b526550"
            ).hexToBytes()

        val ciphertext = SapCrypto.chacha20Poly1305Encrypt(key, nonce, aad, plaintext)
        assertTrue(ciphertext.contentEquals(expected))
        assertTrue(
            SapCrypto.chacha20Poly1305Decrypt(key, nonce, aad, ciphertext)
                .contentEquals(plaintext)
        )

        val tampered = ciphertext.copyOf()
        tampered[0] = (tampered[0] + 1).toByte()
        try {
            SapCrypto.chacha20Poly1305Decrypt(key, nonce, aad, tampered)
            fail("tampered ciphertext was accepted")
        } catch (expectedFailure: Exception) {
            // expected
        }
    }

    private fun ByteArray.hex(): String =
        joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    private fun String.hexToBytes(): ByteArray =
        chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}

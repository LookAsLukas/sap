package com.example.sap

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

internal object SapCrypto {
    fun sha256(vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        parts.forEach { digest.update(it) }
        return digest.digest()
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** HKDF-Expand with an explicit PRK (no extra extract). */
    private fun hkdfExpandRaw(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val output = ByteArrayOutputStream()
        var block = ByteArray(0)
        var counter = 1
        while (output.size() < length) {
            block = hmacSha256(prk, block + info + byteArrayOf(counter.toByte()))
            val take = minOf(block.size, length - output.size())
            output.write(block, 0, take)
            counter++
        }
        return output.toByteArray()
    }

    /** Matches cryptography's HKDF(salt=salt, info=None, length=32).derive(ikm). */
    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray =
        hkdfExpandRaw(hmacSha256(salt, ikm), ByteArray(0), 32)

    /**
     * Matches cryptography's HKDF(salt=None, info=info, length=N).derive(prk).
     * With salt=None, cryptography uses a zero-filled salt, which adds an
     * extract step before the expansion.
     */
    fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray =
        hkdfExpandRaw(hmacSha256(ByteArray(32), prk), info, length)

    fun generateEd25519KeyPair(random: SecureRandom): Pair<ByteArray, ByteArray> {
        val generator = Ed25519KeyPairGenerator()
        generator.init(Ed25519KeyGenerationParameters(random))
        val pair = generator.generateKeyPair()
        val private = pair.private as Ed25519PrivateKeyParameters
        val public = pair.public as Ed25519PublicKeyParameters
        return Pair(private.encoded, public.encoded)
    }

    fun ed25519PublicFromPrivate(privateRaw: ByteArray): ByteArray =
        Ed25519PrivateKeyParameters(privateRaw, 0).generatePublicKey().encoded

    fun ed25519Sign(privateRaw: ByteArray, message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(privateRaw, 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun ed25519Verify(publicRaw: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        return try {
            val signer = Ed25519Signer()
            signer.init(false, Ed25519PublicKeyParameters(publicRaw, 0))
            signer.update(message, 0, message.size)
            signer.verifySignature(signature)
        } catch (e: Exception) {
            false
        }
    }

    fun generateX25519KeyPair(random: SecureRandom): Pair<ByteArray, ByteArray> {
        val generator = X25519KeyPairGenerator()
        generator.init(X25519KeyGenerationParameters(random))
        val pair = generator.generateKeyPair()
        val private = pair.private as X25519PrivateKeyParameters
        val public = pair.public as X25519PublicKeyParameters
        return Pair(private.encoded, public.encoded)
    }

    fun x25519Agree(privateRaw: ByteArray, peerPublicRaw: ByteArray): ByteArray {
        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(privateRaw, 0))
        val shared = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(peerPublicRaw, 0), shared, 0)
        if (contentEquals(sha256(shared), sha256(ByteArray(32)))) {
            throw SapException("invalid X25519 shared secret")
        }
        return shared
    }

    fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray
    ): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "ChaCha20-Poly1305"),
            IvParameterSpec(nonce)
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray
    ): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "ChaCha20-Poly1305"),
            IvParameterSpec(nonce)
        )
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertextWithTag)
    }

    private fun contentEquals(a: ByteArray, b: ByteArray): Boolean =
        a.size == b.size && a.indices.all { a[it] == b[it] }
}

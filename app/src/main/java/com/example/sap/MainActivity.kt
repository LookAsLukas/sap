package com.example.sap

import android.os.Bundle
import android.text.method.ScrollingMovementMethod
import android.util.Log
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var serverInput: EditText
    private lateinit var serverKeyInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var enrollButton: Button
    private lateinit var connectButton: Button
    private lateinit var payloadInput: EditText
    private lateinit var sendButton: Button
    private lateinit var logText: TextView

    private var enrolled = false
    private var connected = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusText = findViewById(R.id.statusText)
        serverInput = findViewById(R.id.serverInput)
        serverKeyInput = findViewById(R.id.serverKeyInput)
        tokenInput = findViewById(R.id.tokenInput)
        enrollButton = findViewById(R.id.enrollButton)
        connectButton = findViewById(R.id.connectButton)
        payloadInput = findViewById(R.id.payloadInput)
        sendButton = findViewById(R.id.sendButton)
        logText = findViewById(R.id.logText)
        logText.movementMethod = ScrollingMovementMethod()

        serverInput.setText("10.0.2.2:8443")
        restoreEnrolledState()

        enrollButton.setOnClickListener {
            val endpoint = parseEndpoint() ?: return@setOnClickListener
            val token = tokenInput.text.toString().trim()
            if (token.isEmpty()) {
                log("Enter an enrollment token")
                return@setOnClickListener
            }
            val client = setupClient(endpoint) ?: return@setOnClickListener

            enrollButton.isEnabled = false
            log("Enrolling over TLS 1.3…")
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    val id = client.enroll(token)
                    Pair(id, client.lastError)
                }
                if (result.first != null) {
                    enrolled = true
                    log("Enrolled: app_instance_id=${result.first}")
                    log("App public key: ${client.getAppPublicKeyHex()}")
                    log("Data endpoint (plaintext TCP): ${client.getDataEndpoint()}")
                } else {
                    log("Enrollment failed: ${result.second}")
                }
                refreshButtons()
            }
        }

        connectButton.setOnClickListener {
            val endpoint = parseEndpoint() ?: return@setOnClickListener
            val client = setupClient(endpoint) ?: return@setOnClickListener

            connectButton.isEnabled = false
            log("Handshaking over plaintext TCP with SAP/1 crypto…")
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    val ok = client.handshake()
                    Pair(ok, client.lastError)
                }
                if (result.first) {
                    connected = true
                    log("Handshake complete, session ready")
                } else {
                    connected = false
                    log("Handshake failed: ${result.second}")
                }
                refreshButtons()
            }
        }

        sendButton.setOnClickListener {
            val value = payloadInput.text.toString().trim().toDoubleOrNull()
            if (value == null || !value.isFinite()) {
                log("Enter a finite numeric reading")
                return@setOnClickListener
            }
            val client = try {
                SapClientFactory.get()
            } catch (e: Exception) {
                log("Initialize the client first")
                return@setOnClickListener
            }
            val sensorId = ByteArray(16).also { it[15] = 1 }

            sendButton.isEnabled = false
            lifecycleScope.launch {
                val result = withContext(Dispatchers.IO) {
                    val ok = client.sendReading(sensorId, value)
                    Pair(ok, client.lastError)
                }
                if (result.first) {
                    log("Reading sent: $value °C")
                    payloadInput.setText("")
                } else {
                    connected = false
                    client.close()
                    log("Send failed: ${result.second}. Reconnect and try again.")
                }
                refreshButtons()
            }
        }
    }

    private data class Endpoint(val host: String, val port: Int)

    private fun parseEndpoint(): Endpoint? {
        val parts = serverInput.text.toString().trim().split(":")
        if (parts.size != 2) {
            log("Server must be in host:port format")
            return null
        }
        val port = parts[1].toIntOrNull()
        if (port == null || port !in 1..65535) {
            log("Invalid port")
            return null
        }
        return Endpoint(parts[0], port)
    }

    /** Re-enable Connect when a previously enrolled identity is stored on the device. */
    private fun restoreEnrolledState() {
        val parts = serverInput.text.toString().trim().split(":")
        if (parts.size == 2) {
            val port = parts[1].toIntOrNull()
            if (port != null) {
                try {
                    val client = SapClientFactory.init(this, parts[0], port)
                    if (client.getAppInstanceIdHex() != null) enrolled = true
                } catch (e: Exception) {
                    Log.w("MainActivity", "Could not restore session", e)
                }
            }
        }
        refreshButtons()
    }

    private fun setupClient(endpoint: Endpoint): SapClient? {
        val client = try {
            SapClientFactory.init(this, endpoint.host, endpoint.port)
        } catch (e: Exception) {
            log("Client setup failed: ${e.message}")
            return null
        }
        val keyHex = serverKeyInput.text.toString().trim()
        if (keyHex.isEmpty()) {
            log("Enter the server_public_key printed by the server")
            return null
        }
        try {
            client.setServerPublicKey(hexToByteArray(keyHex))
        } catch (e: Exception) {
            log("Invalid server public key: ${e.message}")
            return null
        }
        val existingId = client.getAppInstanceIdHex()
        if (existingId != null) {
            enrolled = true
            log("Loaded stored app_instance_id=$existingId")
        }
        return client
    }

    private fun refreshButtons() {
        statusText.text = when {
            connected -> getString(R.string.status_connected)
            enrolled -> getString(R.string.status_enrolling)
            else -> getString(R.string.status_disconnected)
        }
        connectButton.isEnabled = enrolled && !connected
        sendButton.isEnabled = connected
    }

    private fun log(message: String) {
        Log.d("MainActivity", message)
        logText.post {
            logText.append("$message\n")
            logText.scrollTo(0, logText.layout?.height ?: 0)
        }
    }

    private fun hexToByteArray(hex: String): ByteArray {
        val cleaned = hex.lowercase().replace(" ", "").replace(":", "")
        require(cleaned.length % 2 == 0) { "hex string must have an even length" }
        return cleaned.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }
}

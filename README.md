# Part 1 of the Lab4
Repository link: https://github.com/LookAsLukas/sap

## Files
- `SAP.md`: main communication protocol description, along with its possible vulnerabilities and ways of dealing with them
- `SAP-E.md`: enrollment protocol description; used once to establish trust between server and client
- `PROMPTS.log`: log of all the prompts for this lab, LLM responses are shortened
- `server/`: server source code and entry point (`main.py`)
- `server/tests/`: scripts that simulate various client scenarios
- `app/`: Android client (Kotlin) and its Gradle build scripts

## Requirements
- Python 3 with `pip install -r requirements.txt`
- Android SDK 34 with an x86_64 system image, plus the emulator package
- JDK 21 for building the app (the project scripts force it, so a different system default is fine)

## Running the server

Generate a one-time enrollment token (each token can only be used once):

```bash
python server/tests/token_util.py
```

Start the server. `--listen` is the TLS 1.3 enrollment endpoint; `--data-listen`
is the separate plain TCP SAP/1 endpoint. Use `server.key` from the repo root so
the pinned server key stays the same across restarts:

```bash
python -m server.main \
    --listen 0.0.0.0:8443 \
    --data-listen 0.0.0.0:8444 \
    --token sape1_4fuSGlkGAZsWCwJsogdiALU9-q4h6RfI6WlSJwsyD2PtpQ4V_kjPYQX0drAf2fHo \
    --server-key server.key
```

The server prints `server_public_key=<64 hex chars>` on startup. Copy that value into the app — it is the key the app pins.

The signed enrollment response tells the app where the plaintext SAP/1 endpoint
is. For the Android emulator, advertise `10.0.2.2:8444` so the app can reach the
host machine, while the server still listens on `0.0.0.0:8444`:

```bash
python -m server.main ... --data-advertise 10.0.2.2:8444
```

TLS is used only for enrollment. The SAP/1 handshake and data frames use plain
TCP with the custom X25519/Ed25519/HKDF/ChaCha20-Poly1305 protocol.

## Connecting the Android app

1. Build, launch the emulator, and install the APK in one step:

   ```bash
   cd app
   ./emulator.sh
   ```

   The script builds with JDK 21, launches the `poco_sim` AVD (pass another AVD name or extra emulator flags if needed), waits for boot, and installs `app/build/outputs/apk/debug/sap-client-debug.apk`. To build without launching an emulator, run `./build.sh assembleDebug` (or `./build.fish assembleDebug`) instead.

2. Launch the app (the script also prints this command):

   ```bash
   adb shell am start -n com.example.sap/.MainActivity
   ```

3. In the app:
   - **Enrollment endpoint**: `10.0.2.2:8443` when running on the emulator (`10.0.2.2` is the emulator's alias for the host machine). Use the machine's LAN address when running on a physical device.
   - **server_public_key**: paste the hex value printed by the server.
   - **Token**: paste the one-time token.
   - Tap **Enroll**, then **Connect**, then enter a temperature value and tap **Send reading**. Enrollment uses TLS 1.3; **Connect** uses the plaintext `data_endpoint` received in the signed enrollment response.

The app stores the resulting `app_instance_id`, its long-term key, and the
`data_endpoint`, so after the first enrollment you can skip the token and just
**Connect** on later runs. Tokens are single-use; generate a new one for each
new enrollment.

## Examples

Generate a token:

```bash
python server/tests/token_util.py
```

Start the normal Python client (use the `server_public_key` printed by the server):

```bash
python server/tests/client-good.py \
    --server 127.0.0.1:8443 \
    --server-pubkey b08a604d9d451d946ee85930226682dd8c680835bcf394adb44e44473d078884 \
    --token sape1_4fuSGlkGAZsWCwJsogdiALU9-q4h6RfI6WlSJwsyD2PtpQ4V_kjPYQX0drAf2fHo
```

The client connects to `--server` with TLS for enrollment, then reads the signed
`data_endpoint` from the enrollment response and connects to it with plain TCP
for the handshake and data. The other `client-*.py` scripts in `server/tests/`
cover replay, downgrade, bad signature, token reuse, and similar failure cases.

# Part 1 of the Lab4
Repository link: https://github.com/LookAsLukas/sap

## Files
- `SAP.md`: main communication protocol description, along with it's possible vulnerabilities and ways of dealing with them
- `SAP-E.md`: enrollment protocol description, this protocol is used once to establish trust between server and client
- `PROMPTS.log`: log of all the prompts for this lab, LLMs responses are shortened
- `src/`: directory with server source code and entry point
- `testing/`: scripts that simulate various client scenarios

## Examples
Generate a token:
```
python -m testing.token_util
```
Start the server:
```
python -m src.server \
    --listen 127.0.0.1:8443 \
    --token sape1_4fuSGlkGAZsWCwJsogdiALU9-q4h6RfI6WlSJwsyD2PtpQ4V_kjPYQX0drAf2fHo \
    --server-key server.key
```
Start the normal client:
```
python -m testing.client-good \
    --server 127.0.0.1:8443 \
    --server-pubkey b08a604d9d451d946ee85930226682dd8c680835bcf394adb44e44473d078884 \
    --token sape1_4fuSGlkGAZsWCwJsogdiALU9-q4h6RfI6WlSJwsyD2PtpQ4V_kjPYQX0drAf2fHo
```

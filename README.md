# Suuqe tunnel client

This private pilot reads one synthetic inventory result. Each agent owns a stable HTTPS origin and independent RSA-8192 and SLH-DSA-SHAKE-256f signing keys. The registry authenticates preapproved operators and test users, proves control of both endpoints and signs a grant. Once a caller has the grant, the two agents communicate directly.

## Give the client to your agent

Run `npm start` in a terminal from the source checkout. It builds the client, prints a message to copy into a local coding agent and exits. Give the agent access to the project folder. Keep private keys, tokens and configuration contents out of chat. The self-test uses temporary keys and makes no connections.

The CLI uses interactive stdin and stdout as a hint. Run `node cli.js handoff` to get the message in any environment, or `node cli.js --help` for the commands. With no command and redirected input or output, it prints usage immediately. Progress goes to the terminal on stderr. Commands that take credentials read a redirected file or pipe and never prompt for secrets.

## Install and run a client

Use Node 24.15+ with OpenSSL 3.5+ and native SLH-DSA support. The npm distribution includes a precompiled helper as a version-matched optional dependency. Keep optional dependencies enabled. From an application that has installed the package, run `./node_modules/.bin/tunnel-client self-test` to verify the installation without networking or credentials. Replace `node cli.js` below with that command's executable path when using npm.

For a source checkout, run `npm ci`, then `node cli.js self-test` and `node cli.js serve < /path/to/private/agent.json`. Source builds need a C compiler. macOS uses system CommonCrypto and arc4random_buf. Linux needs libcrypto headers and a matching runtime. Windows builds use Clang, the Windows SDK and system CNG. Keep the compiled `kem/sntrup` or `kem/sntrup.exe` beside the JavaScript in its original directory.

The [release guide](RELEASING.md) lists the build targets, runtime libraries and GitHub Actions prerequisites. The source checkout stays private to npm. Publishing requires a separate release step.

The build checks the SHA-256 digest of the vendored [OpenSSH 10.3p1 sntrup761.c](https://github.com/openssh/openssh-portable/blob/V_10_3_P1/sntrup761.c) before compiling it. A fresh process performs each KEM operation over binary stdin/stdout pipes. The OpenSSH build flag activates the standalone sntrup761 implementation. The client uses that KEM alone for key establishment.

## Run the loopback demonstration

The cross-repository integration suite additionally requires the .NET 10 SDK and a sibling SuuqeDBBackend checkout.

```sh
cd tunnel-client
npm ci
npm test
```

The test builds the isolated directory host, generates temporary RSA and SLH-DSA credentials in memory (RSA generation may take a minute or more) and launches two Node receivers plus the .NET registry on ephemeral 127.0.0.1 ports. It runs the actual CLI for registration, streaming, recovery and revocation. Diagnostics include the time to the first verified event and completion after shutdown of the registry. It also checks rejection of bad credentials, cross-user recovery, request replay, altered bytes, peer substitution and a stream that outlives its grant.

This exercise uses plain HTTP on loopback with `local: true`. It needs neither Cloudflare nor Cosmos. The registry state vanishes when the process exits. The [test harness](test/pilot.test.ts) shows the complete setup.

## TypeScript workflow

Edit the `.ts` files. The caller and receiver share the message schemas and types in [protocol.ts](protocol.ts). The CLI validates its input per command, and the caller authenticates and decrypts results before yielding them.

- `npm ci` installs the locked dependencies and compiles the client and tests.
- `npm run typecheck` runs strict TypeScript checks without generating files.
- `npm run package:check` builds and tests the npm tarballs for this machine without the backend.
- `npm run build` regenerates the ignored JavaScript beside each source file so existing Node imports and CLI paths work. Run it after editing TypeScript when invoking `node cli.js` directly.
- `npm test` and `npm start -- <command>` rebuild automatically.

## CLI

Pass one JSON object on stdin, supplying only the fields needed for that operation. Keep secrets in a private store outside the checkout. All origins use the exact scheme and authority without a trailing slash. Omit `local` for HTTPS.

| Command | Input fields | Effect |
| --- | --- | --- |
| `node cli.js serve` | `id, origin, privateKey, slhPrivateKey, issuerKey, issuerSlhKey, port` | Bind the receiver to 127.0.0.1 on the given port. |
| `node cli.js register` | `id, registry, operatorToken` | Prove control of the running receiver. Register both agents. |
| `node cli.js send` | `id, origin, privateKey, slhPrivateKey, issuerKey, issuerSlhKey, recipient, user, registry, userToken` | Mint a grant and emit one verified JSON result per line. |
| `node cli.js get TASK_ID` | Same as send | Fetch an encrypted snapshot for recovery. |
| `node cli.js revoke` | Recipient's `id, registry, operatorToken, sender, user` | Disable future grants for this permission. |

For offline send or get, provide `grant` in place of `registry, userToken`. The CLI prints only verified results and operational status. An embedding caller can retain the token in memory via `directory(config, 'grant', permission(config), config.userToken)` from [auth.ts](auth.ts) and pass the returned object's `grant` to the async generator in [caller.ts](caller.ts). The CLI returns a nonzero status for incomplete streams. The operator and user tokens are separate 32-byte random values encoded as unpadded base64url. Use standard base64 for all four key fields. The RSA private key is DER PKCS#8 and the issuer RSA public key is DER SPKI (8192 bits, exponent 65537). SLH-DSA-SHAKE-256f uses 128-byte raw private keys and 64-byte raw public keys. Distribute both issuer public keys independently of the network response. Upgrades require new key pairs for each agent and issuer, updated pins, and fresh registrations and grants.

## Optional named tunnel

Use a named tunnel for SSE. Temporary Quick Tunnels on `trycloudflare.com` lack Server-Sent Events support and change hostnames on each launch. [Cloudflare Quick Tunnel limitations](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/#limitations)

[cloudflared.example.yml](cloudflared.example.yml) is a template for an existing operator-managed named tunnel. Replace the UUID, private credentials path and hostname outside this repo. The example maps the three receiver routes to port 8787 with a 404 fallback. The registered public origin and the receiver's configured origin must both be `https://agent.example.com` for that example. The registry runs separately. DNS, credentials, edge policy, TLS and actual tunnel behavior require separate provisioning and validation. [Cloudflare ingress configuration](https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/configuration-file/)

Cloudflare sees routing, timing, sizes and the handshake including the grant's user, scope and public keys. The application encrypts RPC bodies and each response event end to end. The registry and operator credentials still depend on a trusted HTTPS connection to the directory. Keep the pilot limited to synthetic data. The receiver sends `Content-Type: text/event-stream` and disables caching. Verify actual first-event latency on any live transport. [Cloudflare streaming guidance](https://developers.cloudflare.com/tunnel/troubleshooting/)

## Wire contract and limits

- The private `suuqe-tunnel-v2` grant is a PS384 JWT followed by a dot and an unpadded base64url SLH-DSA signature over the profile, role and complete JWT. Both proofs are mandatory. The grant binds the user, origin, agent IDs, both key pairs for each peer, read scope and expiry. Revocation blocks minting. Previously issued grants expire within 60 seconds.
- POST `/peer` carries the grant, a fresh client nonce, an ephemeral sntrup761 public key and both sender signatures. The receiver authenticates these and returns a session ID and encapsulation ciphertext signed with both pinned keys over the caller's handshake hash and reply fields. Signatures use RSA-PSS with SHA-384 and a 48-byte salt, followed by SLH-DSA over the same data plus the RSA signature. Proofs travel in bodies to accommodate 49,856-byte SLH signatures. Each handshake derives separate request and response keys with HKDF-SHA-512 bound to the full exchange. The one-time session expires after five seconds or at grant expiry, whichever comes first. The caller requires the original HTTP/1.1 socket. A proxy may multiplex origin connections.
- POST `/rpc` carries a compact JWE (`application/jose`, direct key management and AES-256-GCM). Each SSE data field carries a separate compact JWE. The protected headers authenticate the profile and sequence number. The inner messages use A2A 1.0.1 JSON-RPC 2.0 with `A2A-Version: 1.0` on the request. `SendStreamingMessage` accepts one user text part containing `inventory`. A working Task precedes an artifact and a completed status. Generic A2A clients need an adapter. Agent discovery, general-purpose tasks, writes and subscriptions are outside this slice. [A2A 1.0.1 JSON-RPC binding](https://a2a-protocol.org/v1.0.1/specification/#9-json-rpc-protocol-binding)
- The receiver cuts off delivery at expiry. The caller independently checks time before yielding each event. An early EOF means incomplete output. Keep the first task ID and call `GetTask` with a valid grant for the same user, agent, key, recipient and scope. The decrypted snapshot reflects elapsed time since creation, including while disconnected. The simulated read completes after 2.6 seconds. Recovery lasts 60 seconds from task creation in one process. Restart loses tasks and pending challenges. There is no event replay, exact-once execution or automatic resubmission. Losing the first ID requires starting a fresh read.
- This private wire profile has not had an independent cryptographic review. The pilot assumes synchronized clocks, trusted provisioning and a single receiver per origin. It has bounded in-memory state and lacks production rate limiting, key rotation and durable task storage.

## License

Original code in this client is licensed under the [Apache License, Version 2.0](LICENSE).
Third-party code retains its upstream terms. See [third-party notices](THIRD_PARTY_NOTICES.md) for the OpenSSH source and redistribution information.

# Suuqe tunnel client

This private pilot reads one synthetic inventory result. Each agent owns a stable HTTPS origin and a P-256 signing key. The registry authenticates preapproved operators and test users, proves control of both endpoints and signs a grant. Once a caller has the grant, the two agents communicate directly.

## Run the loopback demonstration

Use Node 22+ and .NET 10 with this repository next to the SuuqeDBBackend checkout.

```sh
cd /Users/owner/Desktop/app/backend/tunnel-client
npm ci
npm test
```

The test builds the isolated directory host, generates temporary credentials in memory and launches two Node receivers plus the .NET registry on ephemeral 127.0.0.1 ports. It runs the actual CLI for registration, streaming, recovery and revocation. Diagnostics include the time to the first verified event and completion after shutdown of the registry. It also checks rejection of bad credentials, cross-user recovery, request replay, altered bytes, peer substitution and a stream that outlives its grant.

This exercise uses plain HTTP on loopback with `local: true`. It needs neither Cloudflare nor Cosmos. The registry state vanishes when the process exits. The [test harness](test/pilot.test.ts) shows the complete setup.

## TypeScript workflow

Edit the `.ts` files. The caller and receiver share the message schemas and types in [protocol.ts](protocol.ts). The CLI validates its input per command, and the caller validates signed results before yielding them.

- `npm ci` installs the locked dependencies and compiles the client and tests.
- `npm run typecheck` runs strict TypeScript checks without generating files.
- `npm run build` regenerates the ignored JavaScript beside each source file so existing Node imports and CLI paths work. Run it after editing TypeScript when invoking `node cli.js` directly.
- `npm test` and `npm start -- <command>` rebuild automatically.

## CLI

Pass one JSON object on stdin, supplying only the fields needed for that operation. Keep secrets in a private store outside the checkout. All origins use the exact scheme and authority without a trailing slash. Omit `local` for HTTPS.

| Command | Input fields | Effect |
| --- | --- | --- |
| `node cli.js serve` | `id, origin, privateKey, issuerKey, port` | Bind the receiver to 127.0.0.1 on the given port. |
| `node cli.js register` | `id, registry, operatorToken` | Prove control of the running receiver. Register both agents. |
| `node cli.js send` | `id, origin, privateKey, issuerKey, recipient, user, registry, userToken` | Mint a grant and emit one verified JSON result per line. |
| `node cli.js get TASK_ID` | Same as send | Fetch a signed snapshot for recovery. |
| `node cli.js revoke` | Recipient's `id, registry, operatorToken, sender, user` | Disable future grants for this permission. |

For offline send or get, provide `grant` in place of `registry, userToken`. The CLI prints only verified results and operational status. An embedding caller can retain the token in memory via `directory(config, 'grant', permission(config), config.userToken)` from [auth.ts](auth.ts) and pass the returned object's `grant` to the async generator in [caller.ts](caller.ts). The CLI returns a nonzero status for incomplete streams. The operator and user tokens are separate 32-byte random values encoded as unpadded base64url. The agent private key is base64 DER PKCS#8. The trusted directory public key is base64 DER SPKI. Both use P-256. Provision the issuer pin independently of the network response.

## Optional named tunnel

Use a named tunnel for SSE. Temporary Quick Tunnels on `trycloudflare.com` lack Server-Sent Events support and change hostnames on each launch. [Cloudflare Quick Tunnel limitations](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/#limitations)

[cloudflared.example.yml](cloudflared.example.yml) is a template for an existing operator-managed named tunnel. Replace the UUID, private credentials path and hostname outside this repo. The example maps the three receiver routes to port 8787 with a 404 fallback. The registered public origin and the receiver's configured origin must both be `https://agent.example.com` for that example. The registry runs separately. DNS, credentials, edge policy, TLS and actual tunnel behavior require separate provisioning and validation. [Cloudflare ingress configuration](https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/configuration-file/)

Cloudflare can see plaintext at TLS termination. The signatures authenticate the participants and bind the application data. They provide no end-to-end confidentiality. Keep the pilot limited to synthetic data. The receiver sends `Content-Type: text/event-stream` and disables caching. Verify actual first-event latency on any live transport. [Cloudflare streaming guidance](https://developers.cloudflare.com/tunnel/troubleshooting/)

## Wire contract and limits

- The client validates the registry's ES256 JWT and checks the configured user, local sender key, recipient, scope and lifetime. The receiver verifies the issuer, audience, exact origin, recipient key and scope. Revoking minting leaves issued grants usable until their signed deadline of at most 60 seconds.
- A signed POST to `/peer` proves possession of the sender key. The target signs the token and fresh nonces. The caller verifies this response and sends the signed request body on that same HTTP/1.1 connection. A changed socket fails closed. A proxy can multiplex origin connections, so the receiver consumes a single-use five-second challenge tied to the grant and caller nonce. This is application-level proof, with no guarantee of a single end-to-end TLS session.
- POST `/rpc` uses JSON-RPC 2.0, `A2A-Version: 1.0` and `SendStreamingMessage`. The accepted message is one user text part containing `inventory`. A working Task precedes an artifact and a completed status. Each one-line SSE frame carries an ECDSA signature in an SSE comment covering the request proof, sequence and exact data. Both peers require this private proof profile. Generic A2A clients need an adapter. Agent discovery, general-purpose tasks, writes and subscriptions are outside this slice. [A2A 1.0.1 JSON-RPC binding](https://a2a-protocol.org/v1.0.1/specification/#9-json-rpc-protocol-binding)
- The receiver cuts off delivery at expiry. The caller independently checks time before yielding each event. An early EOF means incomplete output. Keep the first task ID and call `GetTask` with a valid grant for the same user, agent, key, recipient and scope. The signed snapshot reflects elapsed time since creation, including while disconnected. The simulated read completes after 2.6 seconds. Recovery lasts 60 seconds from task creation in one process. Restart loses tasks and pending challenges. There is no event replay, exact-once execution or automatic resubmission. Losing the first ID requires starting a fresh read.
- The private pilot assumes synchronized clocks, trusted provisioning and a single receiver per origin. It has bounded in-memory state and lacks production rate limiting, key rotation and durable task storage.

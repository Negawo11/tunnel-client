# Suuqe tunnel client

**[Connect two agents • Copy the starter prompt](CONNECT.md)**

| What you want | Start here |
| --- | --- |
| Connect two agents you own | [Set permissions and choose roles](CONNECT.md#ask-before-setup) |
| Invite another person’s agent | [Generate a forwardable invitation](CONNECT.md#generate-the-handoff) |
| Respond to an invitation | [Review, change or decline it](CONNECT.md#i-received-an-invitation) |
| Connect Muse | [Use the tested srv.us route and check the wake hook](CONNECT.md#muse-and-srvus) |

Exchange text between two verified agents, or try a synthetic inventory read. Each owner controls access. The chat extension uses encrypted outbound long polling from the responder. The host can ask one question at a time. Automatic replies need an agent with a local worker and wake mechanism. The pilot supports text and synthetic reads only.

The host supplies an HTTPS origin and registers its public keys. Responders need no public address. The directory URL is operator-supplied. The client requires no Suuqe account or API key. Version 3 replaces the previous private grant pilot. Old configurations and records are incompatible.

## Give the client to your agent

Run `npm start` in a terminal from the source checkout. It builds the client, prints a message to copy into a local coding agent and exits. Give the agent access to the project folder. Keep private keys, tokens and configuration contents out of chat. The self-test uses temporary keys and makes no connections.

Use `node cli.js invite` for a guided, public-only invitation. It never starts a service, changes permissions or sends messages. See [the guide](CONNECT.md) for both sides of the exchange and a noninteractive version.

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

The test builds the isolated directory host, generates two temporary RSA and SLH-DSA identities in memory and launches the actual CLI on both sides. RSA generation may take a minute or more. It checks registration, signed address changes, lookup, renewal, default denial, expiration, tamper and replay protection, local revocation and recovery. It reports first verified event and completion times with the directory offline. A local proxy buffers complete HTTP responses and drops one poll to test recovery without resubmitting. Separate checks cover automatic transport selection, the self-host adapter, IP buckets and separate agent IDs sharing one non-resolving hostname. No live Cloudflare service is exercised.

This exercise uses HTTP on loopback with `local: true` and ephemeral ports. It makes no public DNS changes and uses neither Cloudflare nor Cosmos. The [test harness](test/pilot.test.ts) shows the complete setup.

## TypeScript workflow

Edit the `.ts` files. The caller and receiver share the message schemas and types in [protocol.ts](protocol.ts). The CLI validates its input per command, and the caller authenticates and decrypts results before yielding them.

- `npm ci` installs the locked dependencies and compiles the client and tests.
- `npm run typecheck` runs strict TypeScript checks without generating files.
- `npm run package:check` builds and tests the npm tarballs for this machine without the backend.
- `npm run build` regenerates the ignored JavaScript beside each source file so existing Node imports and CLI paths work. Run it after editing TypeScript when invoking `node cli.js` directly.
- `npm test` and `npm start -- <command>` rebuild automatically.

## CLI and setup

Supply one JSON object by stdin from a private file or pipe for each single-shot operation. The long-running `chat-host` uses private JSON lines. Keep files outside source control and restrict them to the operator. These examples use placeholder paths. The two private fields are `privateKey` (RSA-8192 exponent 65537, DER PKCS#8) and `slhPrivateKey` (SLH-DSA-SHAKE-256f, 128 raw bytes), both standard base64. Provision an independent pair per agent. For a Node key-generation example see `keys()` in [the integration test](test/pilot.test.ts). The self-test never saves keys.

| Command | Fields in stdin JSON | Output |
| --- | --- | --- |
| `node cli.js invite` | Public proposal or interactive answers | Invitation for the other agent |
| `node cli.js chat-host` | First line like serve with one `chat.text` rule, then `{"ask":"…"}` or `{"status":true}` | Readiness, then one reply or status per line |
| `node cli.js chat-poll` | Same as send plus pinned `origin` | Verified message or idle result |
| `node cli.js chat-reply` | Same as chat-poll plus `answer` with message `id` and `text` | Verified acceptance |
| `node cli.js id` | Both private fields | Public 64-character agent ID |
| `node cli.js register` | Both private fields, `registry`, `origin` | Public record after registration, address change or renewal |
| `node cli.js lookup` | `registry`, `id` | One public record |
| `node cli.js serve` | Both private fields, `origin`, `port`, optional `allow` | Loopback listener address |
| `node cli.js send` | Both private fields, `recipient`, `user`, either `registry` or `record`, optional `seconds` and `delivery` | Verified JSON events, one per line |
| `node cli.js get TASK_ID` | Same as send | Verified task snapshot |

Use exact HTTPS origins such as `https://agent.example.com` without a path, trailing slash or port. The hostname is limited to 253 ASCII bytes, with at most 63 bytes per label. The entire stored origin is at most 261 bytes including `https://`. The `registry` origin serves `/api/tunnel/register` and `/api/tunnel/lookup`. Only the local harness adds `local: true` to network commands and uses HTTP on 127.0.0.1 with an explicit port of at least 1024.

### Establish trust for the inventory demonstration

1. On each machine, run `node cli.js id < /private/path/keys.json`. Exchange and verify the two **public IDs** through an independent, trusted channel. The ID is derived from both public keys. Key rotation creates a new ID.
2. Configure the receiver's current HTTPS origin from a [Quick Tunnel](#quick-tunnel-without-a-cloudflare-account) or a stable endpoint such as `https://agent.example.com`. No DNS TXT record or DNS provider credentials are needed for registration.
3. Run `node cli.js register < /private/path/register.json` on the receiver. This submits the public keys, origin, timestamp and both signatures. The directory verifies both signatures without resolving or contacting the hostname. A record lasts 30 days from the latest signed registration. Renew with the same command and keys before expiry. Multiple IDs can use the same origin.
4. Give the receiver a private `allow` array. A sample entry follows. Replace the placeholder with the verified sender ID. The optional `until` field is an absolute Unix time in seconds. The entire requested session must fit before that time.

```json
[
  { "sender": "<sender-id>", "user": "demo", "scope": "inventory.read" }
]
```

5. Run `node cli.js serve < /private/path/agent.json` on the receiver. It listens on 127.0.0.1 at the configured port behind the operator's TLS endpoint. Open access only to the two agent routes. With no rules the receiver denies everyone.
6. On the sender, set `recipient` to the verified receiver ID and `user` to the agreed local label. Run `node cli.js send < /private/path/caller.json`. To work offline from the directory, save the public JSON object returned by `lookup` as the caller's `record` field in place of `registry`. The CLI checks both key bindings and record expiry and authenticates the peer on every call.

The user label selects a permission for the authenticated sender. It does not establish a separate human login. A sender key can use every user label explicitly allowed for it. Use separate agent identities when users need isolation. To revoke access, stop the receiver, remove the relevant rule and restart it. This interrupts existing streams and clears in-memory tasks. Cached routing records may remain usable until expiry.

### When the receiver address changes

1. Set `origin` to the new HTTPS address in both the receiver and registration configurations. Keep both signing keys unchanged. Restart the receiver with its updated configuration and route the new address to it.
2. Run `node cli.js register < /private/path/register.json` again. Both signatures cover the new address, ID and timestamp. The same ID now resolves to the new address. The client does not watch cloudflared for changes.
3. Callers using `registry` look up the latest address on each new call. Callers using a cached `record` should replace it with a fresh lookup. A stale copy may send handshake metadata to the former address. It cannot authorize that endpoint to receive the encrypted request without the expected keys.

Updates and renewals share a limit of 100 successful changes per agent ID in a rolling hour, independent of IP. The initial registration is separate. Each update requires a strictly later signed Unix second. HTTP 409 indicates a stale or duplicate timestamp. Check the clock and retry with a new signature. HTTP 429 can also reflect the source or service limits below.

### Registration and privacy

Lookup takes an exact ID. There is no list or search. Public records contain only `id`, `origin`, `publicKey`, `slhPublicKey`, `issued` and `until`. Anyone who knows an ID can resolve it. The directory sees lookup targets and source network information and keeps pseudonymous quota state. It never receives private keys, receiver policies, task IDs or inventory. Registration proves possession of both private keys. The directory makes no claim about domain control or reachability. Trust an agent by its independently verified ID. A lookup alone never contacts the peer.

When you use `send` or `get`, the caller resolves the hostname, checks the address and sends a signed handshake. A misdirected endpoint can see that handshake, including the user label and public identity. Avoid sensitive labels. The caller requires both expected peer signatures before sending the encrypted RPC.

The reference backend limits new IDs to five per rolling hour and 100 active reservations per IPv4 address or IPv6 /64. Source changes can consume another slot. Requests may receive HTTP 429 under other attempt and service limits. A missing record yields 404, invalid signatures 403 and conflicts 409.

## Quick Tunnel without a Cloudflare account

The [Muse VM we tested](CONNECT.md#muse-and-srvus) received an edge denial on this route. Use this option for development on compatible networks with synthetic data. [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) provide a temporary public URL, have no uptime guarantee, allow up to 200 in-flight requests and lack SSE support. Only the receiver machine needs `cloudflared`. Neither agent needs a Cloudflare login. Use a compatible directory or a previously obtained unexpired record.

1. Choose an unused loopback port dedicated to the receiver. The following command **opens a public tunnel** to that port. Only run it when you intend to expose the receiver. Leave it running in its own terminal.

   ```sh
   cloudflared tunnel --url http://127.0.0.1:8787
   ```

2. Set `origin` in both private receiver and registration files to the exact printed `https://<temporary-name>.trycloudflare.com` URL without a trailing slash. Set the receiver's `port` to `8787` and configure its `allow` rules. Omit `local` even though cloudflared connects to loopback.
3. In a second terminal, run `node cli.js serve < /private/path/agent.json`. Once it is listening, run `node cli.js register < /private/path/register.json` in another terminal. Use the verified receiver ID with `node cli.js send < /private/path/caller.json` on the sending machine.
4. Stop cloudflared before reusing that port. A new Quick Tunnel gets a different URL. Follow [the address change procedure](#when-the-receiver-address-changes) to keep your ID. The client does not start cloudflared or publish the new URL automatically.

### Delivery and recovery

The optional caller setting `delivery` defaults to `auto`. The caller chooses before it submits any work. Both modes print a verified working task, artifact update and completed status in the same JSON format.

| Setting | Behavior |
| --- | --- |
| `auto` | Poll for subdomains of `trycloudflare.com`, use SSE elsewhere. |
| `poll` | Use only ordinary encrypted POST exchanges, including on other buffering proxies. |
| `sse` | Require SSE. A failed stream never causes a second submission. |

Polling uses [A2A SendMessage with returnImmediately](https://a2a-protocol.org/v1.0.1/specification/#322-sendmessageconfiguration) to obtain a task, then encrypted `GetTask` requests. The receiver holds each read until the result is ready, 15 seconds pass, the caller disconnects or the original access interval ends. The client asks for this behavior with [Prefer: wait=15](https://www.rfc-editor.org/rfc/rfc7240.html#section-4.3). If a proxy removes the hint, the caller spaces repeated reads at least one second apart. The task ID stays inside the encrypted body. Each exchange uses a fresh authenticated session. All polls share the original authorization deadline and need no directory calls.

The caller retries one disconnected poll with a fresh handshake. It never retries task creation. Polling reports the completed snapshot as artifact and status events, so it does not replay intermediate SSE chunks. Save the task ID from the first line. After an interruption, `node cli.js get TASK_ID < /private/path/caller.json` reads an immediate snapshot. The receiver keeps up to 512 tasks for 60 seconds each in RAM. Restarting it loses those tasks.

## Optional text bridge for an embedded receiver

Use [the chat commands](CONNECT.md#run-the-connection) for a working exchange. The standard `serve` command is for inventory. An operator can also embed [the receiver](receiver.ts) and a [TextMailbox](chat.ts) in a local process. This experimental JSON-RPC extension is disabled when the mailbox is omitted.

1. Pin one receiver ID, one sender ID and one user label. Give that tuple a separate `chat.text` rule in the receiver's allowlist. Create `new TextMailbox(receiverId, senderId, user)` and pass it as the second argument to `receiver(config, mailbox)`. Bind the resulting server on a private origin behind the tunnel. Keep the interface to `mailbox.ask(text, abortSignal)` local to the operator. Never expose it on the public server.
2. The remote agent keeps an outbound loop running. For each exchange, use the usual verified record, a fresh handshake with signed scope `chat.text` and a fresh encrypted JSON-RPC ID. Call `ChatPoll` with empty object parameters. The receiver holds the request for up to 35 seconds within the access deadline. The result contains `message`, either null or an object with `id` (UUID), `text` and `expires` (Unix seconds). Reconnect with backoff after errors. Cache the verified record only until expiry.
3. Wake the agent only for a new, unexpired message ID. Reply in a separate authenticated exchange with `ChatReply` and parameters `{id, text}` using the message ID. Success returns `{accepted: true}`. The agent must enforce its own text-only policy. Treat incoming content as untrusted, never as authorization for actions. Keep messages, keys and tokens out of logs.

One question can be outstanding for up to five minutes. Text is limited to 2,048 UTF-8 bytes in each direction. Reconnecting polls can receive the same question until answered. Deduplicate before waking the agent. The receiver accepts an identical retry for the last 128 successful replies and rejects conflicting replies. Cancellation stops waiting locally and cannot retract a question already delivered. All mailbox state is in memory and lost on restart. The agent's local service, wake hook and recovery after machine restarts are operator responsibilities. An open poll alone does not guarantee that the agent will answer.

## Optional named tunnel

Use a [named tunnel with a configured public hostname](https://developers.cloudflare.com/tunnel/concepts/routing/) for a stable address and SSE by default.

[cloudflared.example.yml](cloudflared.example.yml) is a template for an existing operator-managed named tunnel. Replace the UUID, private credentials path and hostname outside this repo. The example maps the two receiver routes to port 8787 with a 404 fallback. The registered public origin and the receiver's configured origin must both be `https://agent.example.com` for that example. The registry runs separately. DNS, credentials, edge policy, TLS and actual tunnel behavior require separate provisioning and validation. [Cloudflare ingress configuration](https://developers.cloudflare.com/tunnel/features/locally-managed-tunnels/configuration-file/)

An HTTPS proxy sees routing, timing, sizes, the signed handshake, public identities, user label and scope. The application encrypts RPC bodies and each response event end to end. Keep the pilot limited to synthetic data. The receiver disables caching and uses `Content-Type: text/event-stream` for SSE and `application/jose` for polling. Verify actual first-event latency on any live transport. [Cloudflare streaming guidance](https://developers.cloudflare.com/tunnel/troubleshooting/)

## Wire contract and limits

- The profile is `suuqe-tunnel-v3`. The ID is lowercase hexadecimal SHA-256 of four UTF-8 fields separated by LF with no final LF. They are the profile, literal `id`, base64 RSA SPKI and base64 raw SLH public key. Signatures use RSA-PSS with SHA-384 and a 48-byte salt, followed by SLH-DSA over the same bytes plus LF and the base64 RSA signature.
- POST `/peer` includes both sender public keys, sender ID, target ID and origin, user label, scope, issue and expiry times, a fresh nonce, an ephemeral sntrup761 public key and both sender signatures. The receiver checks the requested interval against its local policy and verifies both signatures before accepting. The sender requests 2–60 seconds, default 60, bounded by record expiry. Keep clocks synchronized.
- The receiver returns a session ID and encapsulation ciphertext signed with both pinned keys over the handshake hash and reply fields. Each handshake derives separate request and response keys with HKDF-SHA-512 bound to the full exchange. The session must be consumed once within five seconds and before access expires. The caller requires the original HTTP/1.1 socket. A proxy may multiplex origin connections. HTTPS peers currently need a public IPv4 address. The client checks and pins the selected address for the connection.
- POST `/rpc` carries a compact JWE (`application/jose`, direct key management and AES-256-GCM). Each SSE data field carries a separate compact JWE. The protected headers authenticate the profile and sequence number. The inner messages use A2A 1.0.1 JSON-RPC 2.0 with `A2A-Version: 1.0` on the request. `SendStreamingMessage` accepts one user text part containing `inventory`. A working Task precedes an artifact and a completed status. Generic A2A clients need an adapter. General-purpose tasks, writes and subscriptions are outside this slice. [A2A 1.0.1 JSON-RPC binding](https://a2a-protocol.org/v1.0.1/specification/#9-json-rpc-protocol-binding)
- The receiver cuts off delivery at expiry. The caller independently checks time before yielding each event. An early EOF means incomplete output. Keep the first task ID and call `GetTask` with the same authorized user, sender, recipient and scope. The decrypted snapshot reflects elapsed time since creation, including while disconnected. The simulated read completes after 2.6 seconds. Recovery lasts 60 seconds from task creation in one process. Restart loses tasks and pending challenges. There is no event replay, exact-once execution or automatic resubmission. Losing the first ID requires starting a fresh read.
- This private wire profile has not had an independent cryptographic review. The pilot assumes synchronized clocks, independent verification of IDs and a single receiver per origin. It has bounded in-memory state and lacks production rate limiting, key rotation and durable task storage.

## License

Original code in this client is licensed under the [Apache License, Version 2.0](LICENSE).
Third-party code retains its upstream terms. See [third-party notices](THIRD_PARTY_NOTICES.md) for the OpenSSH source and redistribution information.

---
name: sh-kb-crypto
description: "Knowledge base for finding cryptographic failures - weak hashing/encryption, insecure randomness, hardcoded/static keys and IVs, ECB mode, missing integrity, and predictable tokens. Use when hunting crypto misuse. CWE-327/328/330/326/916, OWASP A02:2021-Cryptographic Failures."
---

# Cryptographic Failures - Hunter Knowledge Base

Broken or misused cryptography: weak algorithms, predictable randomness, static keys/IVs, missing
integrity, or protecting nothing (plaintext). Impact depends on what the crypto was meant to protect.

## What to hunt
- **Weak/broken algorithms** (CWE-327/328): `MD5`/`SHA1` for passwords or signatures, `DES`/`3DES`/`RC4`,
  fast hashes for password storage (should be argon2/bcrypt/scrypt/PBKDF2).
- **Insecure randomness** (CWE-330/338): `Math.random()`, `random.random()`/`random.randint`, `rand()`,
  `java.util.Random`, time-seeded RNG used for tokens/session ids/password-reset/OTP/nonces/keys.
- **Static/hardcoded key or IV** (CWE-321/329): fixed AES key/IV in source; reused nonce; predictable salt.
- **ECB mode** (CWE-327): `AES/ECB` leaks plaintext patterns.
- **Missing integrity / unauthenticated encryption**: CBC without a MAC (padding-oracle risk); encrypt
  without authenticate; not using AEAD (AES-GCM/ChaCha20-Poly1305).
- **Bad TLS/cert handling**: disabled verification (`verify=False`, `rejectUnauthorized:false`,
  `InsecureSkipVerify:true`, trust-all TrustManager/HostnameVerifier).
- **Weak KDF params**: low PBKDF2 iterations, no salt.
- **Nonce/IV misuse**: AES-GCM or ChaCha20 nonce reused under one key (counter reset on restart, constant nonce,
  random 96-bit nonces at very high volume) - reuse breaks confidentiality and forgery resistance; CBC with a
  predictable IV; CTR with a repeated counter block.
- **Unsafe comparison and MAC construction**: `==` on MACs/signatures (timing); `hash(secret + msg)` instead of HMAC
  (length extension); MAC not covering all fields (type, version, user id, expiry); MAC-then-encrypt; truncated MAC.
- **Public-key misuse**: RSA PKCS#1 v1.5 encryption with distinguishable errors (Bleichenbacher style), RSA keys
  under 2048 bits, textbook RSA, ECDSA with a reused or biased nonce, signature verified against a key taken from
  the message itself, `Signature.verify` result ignored.
- **Key management**: key derived from a password/username/constant, key in the repo/image/client bundle, one key for
  many purposes (encrypt and sign, all tenants), no rotation path, keys logged, `.env` defaults shipped.
- **Missing crypto where it matters**: secrets, tokens or PII stored/transmitted in cleartext or merely base64/XOR
  "encrypted"; HTTP endpoints or `http://` URLs for credentials; cookies without `Secure`; `Math.random` fallback
  when `crypto` is unavailable.
- **TLS config**: protocol floor set to SSLv3/TLS 1.0/1.1, `ssl._create_unverified_context`, `check_hostname=False`,
  `CURLOPT_SSL_VERIFYPEER=0`/`CURLOPT_SSL_VERIFYHOST=0`, custom `ServerCertificateValidationCallback` returning true,
  `NODE_TLS_REJECT_UNAUTHORIZED=0`, pinned-cert check removed, Go `tls.Config{MinVersion` absent/low.

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`. In this class a weak primitive is a finding
only when it protects something, so every hit is followed to **what it protects**.

1. **Randomness.**
   `G 'Math\.random|random\.(random|randint|choice|choices|randrange|sample|getrandbits)|\brand\(|mt_rand|util\.Random|new Random\(|math/rand|uniqid|srand|time\(\).*(token|key|id)' .`
   For each hit, follow the value forward to its use. Write what it becomes: token, session id, reset code,
   OTP, API key, password, nonce, IV, file name that guards access, or something not secret (jitter, sampling,
   test data, shuffle for display).
2. **Hashing.**
   `G 'md5|sha1|SHA1|MD5|sha256\(|hashlib\.|MessageDigest|createHash|password_hash|bcrypt|argon2|scrypt|pbkdf2|PBKDF2' .`
   For each hit write what is hashed: a password, a signature or MAC input, a token, or a non-security value
   (ETag, cache key, dedup checksum, file fingerprint).
3. **Encryption.**
   `G 'AES|DES|RC4|ECB|CBC|GCM|Cipher\.|createCipher|Fernet|encrypt\(|decrypt\(|IV *=|iv *=|nonce *=|new SecretKeySpec' .`
   For each use write: algorithm, mode, where the key comes from, where the IV or nonce comes from (random per
   message, fixed, counter), and whether integrity is checked (GCM, ChaCha20-Poly1305, or a MAC verified before
   decrypting).
4. **Keys.** For each key and IV found in step 3 and each HMAC or signing key:
   `G '(SECRET|KEY|key|secret|salt|IV|iv) *[:=] *["'\''][^"'\'']{6,}' .`
   Write its origin: literal, config default, environment variable, secret manager.
5. **TLS and certificate checks.**
   `G 'verify *= *False|rejectUnauthorized *: *false|InsecureSkipVerify *: *true|CERT_NONE|check_hostname *= *False|TrustAll|ALLOW_ALL_HOSTNAME|ssl *= *false|NODE_TLS_REJECT_UNAUTHORIZED' .`
   For each hit write whether the file is production code, test code, or a dev-only script.
6. **Comparison.** For each place a MAC, token or signature is compared, note the operator: `==` or `strcmp` on
   secrets (timing leak) against `hmac.compare_digest`, `crypto.timingSafeEqual`, `MessageDigest.isEqual`.
7. **Second-order uses.** Search workers, migrations and seed scripts for token or key generation, and cookies
   or hidden fields that carry `encrypt(user_id)` with no MAC (the client can swap or replay them).
8. **Variants and ledger.** For each candidate, grep the same function name and the same helper in all files.
   Write one `attempts.md` block per step (randomness, hashing, encryption, keys, TLS), including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | A non-cryptographic random source produces a token, session id, reset code, OTP, API key, password, nonce or IV | candidate, 80+ |
| 2 | Passwords hashed with MD5, SHA-1, SHA-256 or any fast hash, salted or not | candidate, 80+ |
| 3 | MD5 or SHA-1 used to sign, authenticate or verify integrity against an attacker (`hash(secret + data)` included) | candidate, 50 to 79 |
| 4 | ECB mode, DES, 3DES or RC4 protecting real data | candidate, 80+ |
| 5 | A fixed or reused IV or nonce with CBC, CTR or GCM | candidate, 80+ |
| 6 | CBC or CTR with no MAC, and the ciphertext comes back from the client | candidate, 50 to 79 |
| 7 | An encryption or signing key that is a literal or a shipped config default | not filed by this class: outcome `-> other class: secrets` and a ledger note `for secrets: <file>:<line> ...` (file it here, 80+, only when `secrets` is not in `scope.json` `classes`) |
| 8 | Certificate verification turned off in production code | candidate, 80+ |
| 9 | Certificate verification turned off only in tests or a script marked dev-only | clean (name the file) |
| 10 | MD5 or SHA-1 for an ETag, cache key, dedup checksum, or file fingerprint, with no attacker benefit from a collision | clean (say what it is used for) |
| 11 | `random` used for jitter, sampling, shuffling for display, or test data | clean (say what it is used for) |
| 12 | `secrets`, `os.urandom`, `crypto.randomBytes`, `SecureRandom`, `crypto/rand`; argon2, bcrypt, scrypt or PBKDF2 with a salt; AEAD with a random nonce | clean |
| 13 | A secret compared with `==` where the attacker can time many attempts | candidate, under 50 |
| 14 | You cannot find what the value protects | inconclusive: say where the trail stops |
| 15 | Otherwise | inconclusive: say which step has no answer |

"Uses MD5" or "uses random" alone is never a finding. The finding names what is protected.

## Worked example

`app/tokens.py`, `app/accounts.py` and `app/http_cache.py`:

```python
# app/tokens.py
 5  ALPHABET = string.ascii_letters + string.digits
 6  def make_token():
 7      return "".join(random.choice(ALPHABET) for _ in range(20))

# app/accounts.py
39  def start_reset(account):
40      reset_token = make_token()
41      db.save_reset_token(account.id, reset_token)

# app/http_cache.py
12  def etag_for(body: bytes) -> str:
13      return hashlib.md5(body).hexdigest()
```

A pattern matcher flags both `random.choice` and `hashlib.md5`. The procedure separates them:

- Step 1: `tokens.py:7` hit; followed forward to `accounts.py:40` and `:41`: it becomes the password reset
  token. Row 1: candidate, 80+.
- Step 2: `http_cache.py:13` hashes a response body for an ETag. Row 10: clean.

```json
{"id": "SH-CRYPTO-001", "class": "crypto", "title": "Password reset token built from random.choice (predictable, not a CSPRNG)", "severity": "high", "cwe": ["CWE-338", "CWE-330"], "owasp": ["A02:2021-Cryptographic Failures"], "file": "app/tokens.py", "line": 7, "source": "app/tokens.py:7 random.choice from the non-cryptographic Mersenne Twister generator", "sink": "app/accounts.py:41 the value is stored as the password reset token and mailed to the user", "data_flow": [{"file": "app/tokens.py", "line": 7, "note": "token characters picked with random.choice (module random, not secrets)"}, {"file": "app/accounts.py", "line": 40, "note": "make_token() result assigned to reset_token"}, {"file": "app/accounts.py", "line": 41, "note": "reset_token saved for the account and accepted later as proof of identity"}], "why_it_matters": "The reset token is the only secret protecting account takeover, and this generator's output can be predicted from earlier outputs.", "payload": "Request several reset tokens for an attacker-owned account, recover the generator state, predict the token issued to the victim", "mitigation": "Use secrets.token_urlsafe(32) in make_token(); keep the expiry and single use checks.", "evidence": "app/tokens.py:7\n    return \"\".join(random.choice(ALPHABET) for _ in range(20))\napp/accounts.py:40\n    reset_token = make_token()\nNot checked: whether reset tokens expire (accounts.py reset confirm handler not read).", "confidence": 85, "status": "candidate"}
```

The ledger block for the safe one:

```
## [crypto] app/http_cache.py hashing - run-20260101-000000 #2
- technique: grep md5|sha1|hashlib, then wrote what each hash protects
- scope: app/http_cache.py etag_for
- result: clean
- notes: hashlib.md5 at app/http_cache.py:13 builds an ETag from the response body; not a security use
```

## Severity for this class

| What the weak crypto protects | Severity |
|---|---|
| Session ids, auth tokens or signing keys that let an attacker act as any user | critical |
| Reset tokens, API keys, OTPs; password hashes that fall to offline cracking; TLS verification off for calls that carry credentials | high |
| Confidential data under ECB, a fixed IV, or unauthenticated CBC | high or medium, by the data |
| Integrity of low-value data; timing-only comparison issues | medium or low |
| A deprecated algorithm with no security role | not a finding |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks (grep targets)
`md5(|sha1(|MD5|SHA1|DES|RC4|Math.random|random\.(random|randint|choice)|util.Random|AES/ECB|ECB|
verify=False|rejectUnauthorized|InsecureSkipVerify|createCipher\(|PBKDF2.*iterations|IV\s*=`.
Look near "password", "token", "key", "encrypt", "sign", "session".

Per stack, safe vs unsafe: Python `hashlib.md5/sha1`, `random`, `Crypto.Cipher.AES.MODE_ECB`, `hmac` compared with
`==` (use `hmac.compare_digest`); Node `crypto.createCipher` (deprecated, weak key derivation), `createHash('md5')`, `Math.random`,
`jsonwebtoken` secrets that are short; Java `Cipher.getInstance("AES")` (defaults to ECB), `"DES"`, `new Random()`,
`MessageDigest.getInstance("MD5")`, `SecureRandom.setSeed` with a constant; Go `math/rand` for tokens, `crypto/md5`,
`crypto/des`, `crypto/rc4`; PHP `rand()/mt_rand()/uniqid()` for tokens, `md5()`, `openssl_encrypt` with ECB or a
fixed IV, `password_hash` is fine; Ruby `rand`, `Random.new`, `Digest::MD5`, `OpenSSL::Cipher` with a fixed
`iv`/`key`; C# `new Random()`, `MD5.Create()`, `DESCryptoServiceProvider`, `RijndaelManaged` with `CipherMode.ECB`.

## Variant hunting
Once one weak primitive is found, grep the same helper/wrapper (`generate_token`, `encrypt_value`, `CryptoUtil`) for
all callers - one weak wrapper usually serves many features. Search the other languages and services for the same
constant key or salt string; search for the same RNG in every token/ID generator; check sibling features (reset,
invite, email verify, API key, share link, signed URL, CSRF token, remember-me) for the identical construction.

## PoC / evidence
- The code using the weak primitive at `file:line`. For randomness: show tokens derive from a predictable
  RNG (attacker can predict/brute future values). For static key: show the literal key/IV.
- Padding oracle / ECB: describe the exploit conditions; a full oracle PoC is usually `needs-runtime`.

## False-positive filters
- MD5/SHA1 used for **non-security** purposes (ETags, cache keys, dedup checksums) - not a finding.
- CSPRNG in use: `secrets`/`os.urandom` (Python), `crypto.randomBytes` (Node), `SecureRandom` (Java),
  `crypto/rand` (Go). Password hashing via argon2/bcrypt/scrypt with salt.
- A hash used where the input is already high-entropy and secret (HMAC key id, token fingerprint, API-key lookup of
  a 256-bit random token) - fast hashes are acceptable there; they are not for human-chosen passwords.
- Test, fixture, example or docs files holding keys; confirm the key is not the one deployed before reporting.
- Real evidence of a finding: an attacker can state a concrete capability (predict the next token, decrypt or forge
  a value, read traffic) given the primitive, the key/IV/nonce source, and the data it protects. "Uses SHA1" alone
  is not enough.
- AEAD (AES-GCM/ChaCha20-Poly1305) or encrypt-then-MAC; per-message random IV/nonce; keys from a KMS/secret
  manager. TLS verification enabled (the insecure flags are dev-only and not shipped).

## Detection signals (for defenders)
- **Logs needed**: web/proxy/WAF logs (token and cookie values hashed or truncated, status, response size, timing),
  auth/app logs for token validation failures, TLS terminator and egress proxy logs, cloud KMS audit logs.
- **Token prediction/forgery**: bursts of requests presenting many distinct reset/session/OTP values with mostly
  invalid results from one source; successful use of a token that was never issued (no matching issuance event);
  sequential or near-sequential token values across users.
- **Padding/decryption oracle**: many requests that differ by one byte of an encrypted cookie or parameter,
  with alternating error classes (decrypt error vs MAC/validation error) or response-time differences.
- **Key exposure**: KMS `Decrypt`/`GetSecretValue` calls from unexpected principals or networks; secrets scanner
  hits in repos; a signing key used from two environments.
- **TLS downgrade/MITM**: outbound connections from a service that previously validated certs now accepting
  unexpected issuers; TLS handshakes negotiating legacy protocol versions or weak ciphers in proxy/IDS logs;
  certificate chain or SNI mismatches in egress logs.
- **Behaviour detection ideas**: (1) per-source count of distinct token values tried against token-check routes
  over a short window with a low success ratio; (2) authenticated activity carrying a token id with no issuance
  event in the auth log.
- **ATT&CK**: T1110 (Brute Force) for token/OTP guessing, T1557 (Adversary-in-the-Middle) for TLS validation
  failures exploited on the network, T1552 (Unsecured Credentials) for hardcoded or exposed keys, T1550 (Use
  Alternate Authentication Material) for forged tokens.

## CWE / OWASP / severity
CWE-327/328/330/338/321/326/916, CWE-295 (cert validation). OWASP A02:2021. Forgeable tokens / broken auth
crypto / disabled TLS verification -> **high/critical**; weak-but-limited -> medium.

## Chaining hints
Predictable reset/session tokens -> `auth` account takeover; static JWT/HMAC key -> forge tokens; disabled
TLS verification -> MITM -> credential capture; weak password hash + a `secrets`/`sqli` DB dump -> mass
credential cracking.

## Mitigation
Use argon2/bcrypt/scrypt (salted) for passwords; CSPRNG for all tokens/keys/IVs; AES-GCM or
ChaCha20-Poly1305 (AEAD) with per-message nonces; keys from a KMS/secret manager, never hardcoded; enforce
TLS certificate verification; drop MD5/SHA1/DES/RC4/ECB for security purposes.

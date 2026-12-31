# TLS post-quantum check

Reports two separate things from one TLS connection:

- the public-key curve in the server's **leaf certificate**;
- the negotiated **TLS 1.3 group**, and whether its name contains a post-quantum ML-KEM component.

OpenSSL 3.5 or newer is required. The supplied Alpine image uses OpenSSL 3.5.10. Older OpenSSL versions cannot negotiate the groups this demo checks.

## Run the requested demo

```sh
docker build -t tls-pq-check .
docker run --rm tls-pq-check
```

The demo checks `www.nist.gov`, then starts a throwaway local server with a P-384 certificate restricted to X25519. It exits nonzero if NIST's leaf certificate is no longer P-256, if NIST does not negotiate `X25519MLKEM768`, or if the local control differs from P-384/X25519.

To check another TLS 1.3 server:

```sh
docker run --rm --entrypoint /opt/tls-pq-check/check.sh tls-pq-check example.org:443
```

Run the offline integration tests (P-256 and P-384, post-quantum YES and NO):

```sh
docker run --rm --entrypoint /opt/tls-pq-check/test.sh tls-pq-check
```

The same tests run during the image build. No test server private key is kept: each run creates a one-day throwaway certificate in a temporary directory.

## Observed on 31 December 2026

| Target | Leaf certificate key | Negotiated group | Post-quantum KEX |
|---|---|---|---|
| `www.nist.gov:443` | P-256 | X25519MLKEM768 | YES |
| Local test server | P-384 | X25519 | NO |

**Limit:** one check from one network location at one time. It reads the leaf certificate, not the full chain. A post-quantum key exchange and a post-quantum certificate are separate upgrades. Neither result says whether a site is trustworthy or safe.

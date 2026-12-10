# Policy bundle signing (development key)

`dev-only-signing.key.pem` signs policy bundles for the local stack and CI; the decision service in
`docker-compose.yml` trusts `dev-only-signing.pub.pem`. Like the other `dev-only-*` values in this public repository,
it is a throwaway key that protects nothing. In a real deployment keep the private key in a KMS or a CI secret
(`POLICY_SIGNING_KEY`), and give the decision service only the public key.

Signatures are ECDSA P-256 over the bundle file, the format `cosign sign-blob --key` writes, so cosign can check them:

```powershell
cosign verify-blob --key deploy/policy/dev-only-signing.pub.pem --signature bundle.json.sig --insecure-ignore-tlog bundle.json
```

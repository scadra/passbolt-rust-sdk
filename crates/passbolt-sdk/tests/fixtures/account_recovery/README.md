# Account recovery: data of the browser extension

Keys and messages of the test data of the browser extension (`passbolt-styleguide`,
`test/fixture/pgpKeys/keys.js` and
`src/shared/models/entity/accountRecovery/accountRecoveryPrivateKeyPasswordEntity.test.data.js`),
as OpenPGP.js wrote them, for the SDK to review the requests the extension makes.

| File | What | Passphrase |
|---|---|---|
| `organization_private.asc`, `organization_public.asc` | The key of the organization, `28FBD103…893F` | `account-recovery-organization@passbolt.dev` |
| `organization_revoked.asc` | The same key, revoked | |
| `request_private.asc`, `request_public.asc` | The key of a request, `CF7975FF…6645` | `account-recovery-request@passbolt.dev` |
| `ada_public.asc`, `betty_public.asc` | The keys of ada (`f848277c-…`, `03F60E95…054F`) and betty of the extension | |
| `ada_password.asc`, `betty_password.asc` | The secrets of their backups, for the key of the organization, signed by them, for `https://passbolt.local` | |
| `substitution_password.asc` | A secret of ada's backup of another type: the secret substitution attack | |
| `ada_private_key_backup.asc` | The backup of ada's private key, encrypted by OpenPGP.js with the secret of `ada_password.asc` (`f7cf1fa0…6112`) as password, signed by her (`accountRecoveryPrivateKeyEntity.test.data.js`) | |

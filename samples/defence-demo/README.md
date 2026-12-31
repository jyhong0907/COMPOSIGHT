# Defence demonstrations

## Grav / Twig repository context
Upload grav-twig/composer.lock alone first, then scan again with grav-twig/composer.json. Select twig/twig and keep bulk file downloads off. This is an existing reduced demo snapshot, not a complete installable Grav project. The lock records getgrav/Twig; the manifest explicitly lists getgrav/twig. COMPOSIGHT can show the declaration; team approval and malicious intent are not established. Current Packagist/GitHub results depend on API availability and branch changes.

## Automatically retrieved publisher checksum
Scan one release: composer/composer, version 2.8.12. Open Distribution and upload composer-hash/composer.phar. Leave Expected SHA-256 empty and click Check file hash. Expected: Reference found and Digest match. The reference comes from https://getcomposer.org/download/2.8.12/composer.phar.sha256sum. Network access is required. This is publisher HTTPS trust, not a signed provenance claim.

Repeat with composer-hash/modified/composer.phar (same filename, deliberately changed bytes). Expected: Digest mismatch. Both files are for hashing only; no execution is needed. verified-result.json and modified-result.json record the actual automated checks performed during preparation.

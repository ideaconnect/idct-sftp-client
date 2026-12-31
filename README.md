# idct/sftp-client

Typed PHP 8.2+ wrapper around `ext-ssh2` that simplifies file upload / download
over SSH / SCP / SFTP. Built for predictable error handling, fingerprint
verification, and a clean unit-testable seam over the procedural `ssh2_*` API.

The 1.0 release adds atomic uploads, resume, recursive directory
operations, streaming sources/sinks, progress callbacks, retry policies,
known-hosts verification, and opt-in checksum verification — see the
[feature index](#features) below.

[![codecov](https://codecov.io/gh/ideaconnect/idct-sftp-client/graph/badge.svg?token=BMoR41kXtF)](https://codecov.io/gh/ideaconnect/idct-sftp-client)
[![CI](https://github.com/ideaconnect/idct-sftp-client/actions/workflows/ci.yml/badge.svg)](https://github.com/ideaconnect/idct-sftp-client/actions/workflows/ci.yml)

## Sponsorship ❤️

This project is maintained on the side and looking for sponsors to keep the
modernization moving forward. If your team relies on it, please consider
chipping in — every contribution helps keep this library alive:

[![Sponsor on GitHub](https://img.shields.io/github/sponsors/ideaconnect?style=for-the-badge&logo=githubsponsors&logoColor=white&label=Sponsor&color=ea4aaa)](https://github.com/sponsors/ideaconnect)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/idct)

Thank you to everyone who already supports the project! 🙏

## Contents

- [Sponsorship ❤️](#sponsorship-️)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Features](#features) — thematic feature index
- [Authentication](#authentication)
- [Host-key fingerprint verification](#host-key-fingerprint-verification)
- [Operations](#operations)
- [Atomic uploads & resume](#atomic-uploads--resume)
- [Streaming uploads / downloads (incl. S3 sources)](#streaming-uploads--downloads-incl-s3-sources)
- [Progress tracking](#progress-tracking)
- [Recursive directory operations](#recursive-directory-operations)
- [Retry policy](#retry-policy)
- [Checksum verification](#checksum-verification)
- [Prefixes](#prefixes)
- [Error handling](#error-handling)
- [Logging](#logging)
- [Examples](#examples) — runnable scripts under [`examples/`](examples/)
- [Upgrading from 0.x](#upgrading-from-0x)
- [Development](#development)
- [License](#license)

## Requirements

| Component   | Version           |
|-------------|-------------------|
| PHP         | `>= 8.2`          |
| ext-ssh2    | `>= 1.4`          |
| libssh2     | `>= 1.10`         |

Install ext-ssh2 (Debian/Ubuntu):

```bash
sudo apt-get install php-ssh2
```

Alpine:

```bash
apk add php-pecl-ssh2
```

Or manually using PECL

```bash
pecl install ssh2
```

(depending on your OS it may be required to install the `ssh2-beta` version)

## Installation

```bash
composer require idct/sftp-client:^1.0
```

## Quick start

```php
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Security\SecurityProfile;
use IDCT\Networking\Ssh\SftpClient;

$client = new SftpClient();
$client->setCredentials(Credentials::withPassword('alice', 'super-secret'));
$client->connect(
    host: 'sftp.example.com',
    port: 22,
    timeoutSeconds: 5,
    // The SHA-256 of the server's ed25519 host key, 64 hex digits (needs ext-ssh2 >= 1.6.1;
    // see "Host-key fingerprint verification" for SHA-1 and how to get the digest).
    expectedFingerprint: 'a487788923aec6567d71195c0560044c5a354f89af6e1d4ef803645e8301cf16',
    // Modern accepts only ed25519 host keys, so the session gets the key the pin is for.
    securityProfile: SecurityProfile::Modern,
);

$client->upload('/local/path/file.bin', '/remote/incoming/file.bin');
$client->download('/remote/outgoing/report.csv', '/local/reports/report.csv');

$client->close();
```

`SftpClient` implements `__destruct()` that closes the SSH session, so leaked
instances still send `SSH_MSG_DISCONNECT` to the peer.

> **Verified by Behat:** [`readme.feature → Quick start round-trips a small file`](tests/functional/features/readme.feature)

## Features

| Topic | Where to read more |
|---|---|
| Authentication (password / pubkey / both / loader) | [§ Authentication](#authentication) |
| Host-key fingerprint pinning + `known_hosts` file | [§ Host-key fingerprint verification](#host-key-fingerprint-verification) |
| File ops (upload / download / SCP / stat / mkdir / rmdir / …) | [§ Operations](#operations) |
| **Atomic uploads + resume** | [§ Atomic uploads & resume](#atomic-uploads--resume) |
| **Streaming sources / sinks (e.g. S3)** | [§ Streaming uploads / downloads](#streaming-uploads--downloads-incl-s3-sources) |
| **Progress callbacks** | [§ Progress tracking](#progress-tracking) |
| **Recursive directory operations** | [§ Recursive directory operations](#recursive-directory-operations) |
| **Retry policy & lazy reconnect** | [§ Retry policy](#retry-policy) |
| Request timeout (a server that stops answering) | [§ Request timeout](#request-timeout) |
| Checksum verification (opt-in) | [§ Checksum verification](#checksum-verification) |
| Logging (PSR-3) | [§ Logging](#logging) |
| Runnable examples | [`examples/`](examples/) |
| SemVer policy | [`COMPATIBILITY.md`](COMPATIBILITY.md) |
| Disclosure policy | [`SECURITY.md`](SECURITY.md) |

## Authentication

```php
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Auth\StaticCredentialsLoader;

// password
Credentials::withPassword('alice', 'secret');

// public key
Credentials::withPublicKey('alice', '/path/id_rsa.pub', '/path/id_rsa', 'passphrase-or-null');

// multi-factor: both pubkey AND password legs must succeed
Credentials::withBoth('alice', 'secret', '/path/id_rsa.pub', '/path/id_rsa');

// anonymous (ssh2_auth_none)
Credentials::withNone('guest');
```

`Credentials` is a `final readonly` value object. Password and passphrase
parameters are marked `#[\SensitiveParameter]` so they are redacted from PHP
stack traces, and `__debugInfo()` replaces them with `***REDACTED***` in
`var_dump` / `print_r` / error-log dumps.

For dynamic per-host secret resolution (Vault, AWS Secrets Manager,
GCP Secret Manager, …), implement
`IDCT\Networking\Ssh\Auth\CredentialsLoaderInterface` and wire it in:

```php
$client->setCredentialsLoader($myVaultLoader);     // fires on every connect()
// Mutually exclusive with setCredentials().
```

One client can serve several hosts, one after the other: `connect()`
replaces the session the client had. When it fails, the client has no
session, and a transfer throws `ConnectionException` instead of reaching
the previous host.

For after-the-fact rate-limiting on auth failures:

```php
use IDCT\Networking\Ssh\Auth\AuthFailureRateLimiter;

$client->setAuthFailureRateLimiter(new AuthFailureRateLimiter(
    thresholdFailures: 3,
    baseDelayMs: 1_000,
    maxDelayMs: 60_000,
));
```

> **Verified by Behat:**
> [`connect.feature`](tests/functional/features/connect.feature) (password / wrong-password / pubkey),
> [`readme.feature → setCredentialsLoader resolves credentials at connect-time`](tests/functional/features/readme.feature).
> **Unit tests:** [`AuthFailureRateLimiterTest`](tests/unit/Auth/AuthFailureRateLimiterTest.php), [`CredentialsLoaderTest`](tests/unit/Auth/CredentialsLoaderTest.php).

## Host-key fingerprint verification

```php
use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;
use IDCT\Networking\Ssh\Security\SecurityProfile;

$client->connect(
    'sftp.example.com',
    22,
    timeoutSeconds: 5,
    expectedFingerprint: 'a487788923aec6567d71195c0560044c5a354f89af6e1d4ef803645e8301cf16',
    fingerprintAlgorithm: FingerprintAlgorithm::Sha256,   // default
    fingerprintEncoding:  FingerprintEncoding::Hex,       // default
    securityProfile:      SecurityProfile::Modern,        // ed25519 host keys only
);

// With ext-ssh2 older than 1.6.1, pin the SHA-1 instead:
$client->connect(
    'sftp.example.com',
    22,
    expectedFingerprint: '6F:CE:65:A2:47:22:3C:67:AF:7F:69:55:3D:BF:B7:28:DC:23:84:FC',
    fingerprintAlgorithm: FingerprintAlgorithm::Sha1,
    securityProfile: SecurityProfile::Modern,
);
```

The pin is the digest of the server's host key blob:

- `FingerprintEncoding::Hex` (default): 32, 40 or 64 hex digits for `Md5`,
  `Sha1` or `Sha256`. Letter case does not matter, `:` separators are
  allowed, and so is one leading label of the chosen algorithm (`MD5:`,
  `SHA1:`, `SHA256:`), so `ssh-keygen -l -E md5`'s `MD5:10:7c:...` works
  as printed.
- `FingerprintEncoding::Raw`: the 16, 20 or 32 raw bytes, compared byte for
  byte.
- `FingerprintAlgorithm::Sha256` (default) needs **ext-ssh2 1.6.1 or later**,
  the first release with `SSH2_FINGERPRINT_SHA256`. With an older ext-ssh2,
  `connect()` refuses a SHA-256 pin with `ConfigurationException` before it
  opens a session; use `FingerprintAlgorithm::Sha1` there.
- OpenSSH's default `SHA256:<base64>` form (`ssh-keygen -l`) is not hex and
  is refused with a `ConfigurationException` that says so.

One way to get the hex digest of a server's key (check it out of band, for
example on the server itself, before you trust it):

```bash
ssh-keyscan -t ed25519 -p 22 sftp.example.com 2>/dev/null | awk '$2 == "ssh-ed25519" {print $3}' | base64 -d | sha256sum | cut -d' ' -f1
# sha1sum for FingerprintAlgorithm::Sha1. The same digest the server shows with
# `ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub`, in base64 there.
```

The pipeline hashes the server's `ssh-ed25519` key, and a pin matches only
the key the session negotiates. `SecurityProfile::Modern` accepts only
`ssh-ed25519` host keys, so the examples above pass it. Without a profile,
libssh2 may negotiate another key type (a stock OpenSSH server also has
ECDSA and RSA keys, and libssh2 1.11 picks ECDSA there), and the pin does
not match. A mismatch message shows the digest of whatever key the server
sent: check that key out of band too before you pin it.

A wrong pin of the right shape disconnects and throws
`HostKeyVerificationException` — the auth handshake never starts, and the
connection is not retried. A pin of the wrong shape (or a SHA-256 pin
without ext-ssh2 1.6.1) throws `ConfigurationException` before connecting,
and is not retried either.

For persistent host pinning across runs, use an OpenSSH-format
`known_hosts` file:

```php
use IDCT\Networking\Ssh\KnownHosts\UnknownHostPolicy;

$client->connect(
    'sftp.example.com',
    22,
    knownHostsFile: '/etc/idct/known_hosts',
    onUnknownHost: UnknownHostPolicy::Reject,           // or TrustOnFirstUse
);
```

`TrustOnFirstUse` appends a custom `sha1-fpr` entry on first connection.
On subsequent connects the entry is matched. A key change at the same
host raises `HostKeyVerificationException` regardless of policy — mismatch
is always treated as a MITM signal. An unknown host under `Reject` raises
it too. Neither is retried.

If several servers with different keys answer under one name, use a
`known_hosts` file with all their keys instead of a pin: a pin holds one
key, and the first server that shows another one ends the call.

> **Why SHA-1, not SHA-256:** `SSH2_FINGERPRINT_SHA256` only exists from
> ext-ssh2 1.6.1 on; the library's floor is `ext-ssh2 >= 1.4`. The
> `sha1-fpr` keytype is non-standard but OpenSSH skips unknown keytypes
> when reading the file, so the file remains safe to share with
> `ssh(1)`'s own entries. Details in
> [`src/KnownHosts/KnownHostsFile.php`](src/KnownHosts/KnownHostsFile.php).

> **Verified by Behat:** [`known-hosts.feature`](tests/functional/features/known-hosts.feature)
> (TOFU first connect + repeat connect, Reject on unknown host, tampered mismatch).
> `expectedFingerprint`: [`connect.feature`](tests/functional/features/connect.feature)
> (the server's real SHA-1 in upper case with colons, its real SHA-256 with the
> defaults — connects on ext-ssh2 1.6.1, `ConfigurationException` before it — and
> a mismatch).

## Operations

```php
$client->upload($local, $remote);                // SFTP, atomic by default
$client->download($remote, $local);              // SFTP
$client->scpUpload($local, $remote);             // SCP (never atomic — one-shot push)
$client->scpDownload($remote, $local);           // SCP

$client->remove('/data/file.bin');
$client->rename('/data/old.bin', '/data/new.bin');

$client->makeDirectory('/data/sub', mode: 0755, recursive: true);
$client->removeDirectory('/data/sub');           // must be empty

$client->stat('/data/file.bin');                 // stat-style array
$client->fileExists('/data/file.bin');           // bool
$client->getFileList('/data');                   // list<string>, no . / ..
$client->getFileList('/data', includeDotEntries: true);

$client->enableFileSizeVerification();           // post-transfer size check
```

> **Verified by Behat:**
> [`transfer.feature`](tests/functional/features/transfer.feature) (SFTP round-trip),
> [`ops.feature`](tests/functional/features/ops.feature) (`stat`, `fileExists`, `getFileList` ± dot entries, recursive `makeDirectory`, `rename`),
> [`filesystem.feature`](tests/functional/features/filesystem.feature) (mkdir / remove / rename error paths),
> [`needs-shell.feature`](tests/functional/features/needs-shell.feature) (`scpUpload` / `scpDownload` — runs against the OpenSSH fixture only),
> [`readme.feature → enableFileSizeVerification accepts a clean upload`](tests/functional/features/readme.feature).

## Atomic uploads & resume

`upload()` is atomic by default: the bytes land in a hidden
`.{basename}.partial-{uuid}` sibling, then `ssh2_sftp_rename`s onto the
final path. Mid-transfer failures are best-effort cleaned up; nothing
half-written ever appears at the destination filename. With a
[remote hasher](#checksum-verification) the partial is compared before
that move, so a file that fails the checksum never appears there either.

A session that drops during an upload cannot delete its partial. The
client deletes it on the new session, before the next attempt sends
anything. The partial stays on the server when no attempt follows the
drop, or when the server refuses the delete, and a `warning`
(`SFTP partial cleanup failed`, with the path under `partial`) then
names it. The file may not be there: the client cannot ask a dead
session whether the partial was created, or moved into place already.
A PHP process that is killed leaves its partial without a record. No
later call deletes a partial that was left.

Replacing an existing file takes more than that rename on most servers.
A stock OpenSSH server (like any server that speaks SFTP version 3)
refuses to rename onto an existing file, and ext-ssh2 cannot send the
`posix-rename@openssh.com` request that would replace it in place. When
that rename fails and the destination is a regular file, the client
moves the old file to a hidden `.{basename}.backup-{hex}` sibling,
renames the partial into place and deletes the backup. `upload()`,
`uploadStream()` and `resumeUpload()` all do this, and so does
`uploadDirectory()` with its default `ConflictPolicy::Overwrite`.

- The destination is missing between the two renames, but it never
  holds a half-written file. If the process dies in that moment, the old
  file is in the `.{basename}.backup-{hex}` sibling.
- If the second of them fails, the old file is moved back and the call
  throws. If moving it back fails too, the exception message names the
  backup's path.
- A directory, or anything else that is not a regular file, at the
  destination is never moved: the call throws.
- A refused rename is not retried: sending the file again gets the same
  answer. A session that drops at the first rename is not a refusal, and is
  retried.
- A session that drops at a later rename is a `TransferException` and is
  not retried. The server may have made that rename or not, so the
  message names both places: if the backup exists it is the old file,
  and a file at the destination is the new one; otherwise the old file
  is at the destination.
- A drop at the delete of the backup does not fail the call: the new
  file is in place. A `warning` (`SFTP backup cleanup failed`, with the
  path under `backup`) names the backup, which may be gone already. No
  later call deletes a backup that was left.
- A new destination costs nothing extra: the extra requests happen only
  when the first rename fails.

Disable atomic uploads on servers where rename does not work at all:

```php
$client->disableAtomicUploads();
```

For resumable transfers on flaky links:

```php
// Auto-detect offset from any existing partial.
$client->resumeUpload('/local/giant.iso', '/remote/giant.iso');

// Or pass an explicit byte offset. The partial on the server must reach it
// and be no longer than the local file.
$client->resumeUpload('/local/giant.iso', '/remote/giant.iso', offset: 1_500_000);

// Downloads mirror it.
$client->resumeDownload('/remote/giant.iso', '/local/giant.iso');

// With an explicit offset the local file must reach it. A longer file is
// cut back to the offset first.
$client->resumeDownload('/remote/giant.iso', '/local/giant.iso', offset: 1_500_000);
```

Behaviour:

- `resumeUpload` appends to a deterministic `.{basename}.resume`
  sibling (libssh2's stream-wrapper accepts `'ab'` for open but
  `fwrite` returns false; we use `'r+b'` + seek to dodge that quirk).
  On success the partial is renamed onto the final path. **On failure
  the partial is preserved** so the next call can pick up where this
  one left off — opposite of atomic upload, which deletes its partial
  where the server can still be reached.
  A [checksum](#checksum-verification) mismatch is the exception: the
  partial is deleted, and the next call without an offset sends the whole
  file. With an offset above 0 that call is a `TransferException`, as
  there is no partial to resume. A partial that cannot be deleted stays,
  and a warning names it.
  With an offset above 0, detected or given, a partial that is shorter
  than the offset or longer than the local file is refused with
  `ConfigurationException` before anything is sent; `offset: 0` uploads
  the whole file again. An offset past the end of the local file is
  refused the same way. Any other given offset above 0 without a partial
  is a `TransferException`, after the retries.
- `resumeDownload` appends to the local file; if the local size and the
  offset both equal the remote size, it's a clean no-op. An explicit
  `offset:` needs a local file of at least that size, and the file is cut
  back to the offset before the copy. With a
  [remote hasher](#checksum-verification) the no-op compares the digests
  first: a file that differs throws on every call until `offset: 0`
  downloads it again.

> **Verified by Behat:**
> [`atomic-and-resume.feature`](tests/functional/features/atomic-and-resume.feature)
> (atomic round-trip, **replacing an existing file with `upload()` / `uploadStream()` / `resumeUpload()`**, **an upload onto a directory leaves it alone**, resume from server-side partial, resume download into a partial local, noop when already complete, **resume upload with explicit `offset:` arg**, **resume upload refuses an offset beyond the partial**, **resume download with explicit `offset:` onto a longer local file**, **a failed checksum leaves the existing file in place after `upload()` and `resumeUpload()`**),
> [`directory-policies.feature → uploadDirectory with onConflict=Overwrite replaces pre-existing remote files`](tests/functional/features/directory-policies.feature),
> [`readme.feature → disableAtomicUploads writes the destination directly (no partial)`](tests/functional/features/readme.feature).
> **Unit tests:** [`AtomicUploadAndResumeTest`](tests/unit/AtomicUploadAndResumeTest.php),
> [`ResumeUploadOffsetTest`](tests/unit/ResumeUploadOffsetTest.php),
> [`ResumeDownloadOffsetTest`](tests/unit/ResumeDownloadOffsetTest.php),
> [`AtomicReplaceTest`](tests/unit/AtomicReplaceTest.php).
> **Runnable:** [`examples/03-resume-upload.php`](examples/03-resume-upload.php).

## Streaming uploads / downloads (incl. S3 sources)

The plain `upload()` / `download()` take filesystem paths. For sources
or sinks that aren't files — S3 objects, generated payloads, HTTP
bodies, in-memory buffers — use the stream variants:

```php
// Upload from any PHP stream resource.
$stream = fopen('http://my-s3-server:9000/bucket/key', 'rb');
// $size is the object's length in bytes: the response's Content-Length
// header (as in examples/07-stream-from-s3.php) or the SDK's ContentLength.
$client->uploadStream($stream, '/remote/from-s3.bin', expectedSize: $size);
fclose($stream);

// Download into any stream resource (returns bytes written).
$sink  = fopen('php://temp/maxmemory:0', 'r+b');
$bytes = $client->downloadStream('/remote/source.bin', $sink);
rewind($sink);
// … now hand $sink to whatever consumer wants the bytes.
```

Give `expectedSize:` for an HTTP or S3 source. PHP reports a normal end
when the server closes the connection early, so without it the call
returns normally with a cut-off file at the destination. A chunked body
has no length to compare with.

Pass `uploadStream()` a blocking stream. A non-blocking one gives an empty
read when its next bytes have not arrived yet: the call then throws
`TransferException` and is not retried. Call
`stream_set_blocking($stream, true)` before the upload. The stream of
`ssh2_exec()` is non-blocking until you do. With ext-ssh2 before 1.6.0 an
early read from it fails instead, and a retry follows the rules below.

`uploadStream` honours the atomic flag (writes to a partial, renames on
success). Both methods accept an optional `ProgressListenerInterface`
([§ Progress tracking](#progress-tracking)) and respect the configured
chunk size (`setChunkSize(int $bytes)`).

A retry ([§ Retry policy](#retry-policy)) starts again where the stream
was when the call began: the client seeks it back to that position, so
an upload sends the whole source and a download writes the file into
the sink once. A stream that cannot seek back is not retried once the
failed attempt read a byte from it (`uploadStream`) or wrote one to it
(`downloadStream`): the call throws that attempt's exception, as with
`NoRetryPolicy`. Such streams are HTTP or S3 bodies, sockets, and
download sinks opened in append mode (`'a'`, `'a+'`), which write at
their end wherever they were sought to. A pipe (`STDIN` or `STDOUT`
connected to a shell pipe, a FIFO, a `proc_open()` pipe) has no
position in PHP (`ftell()` is false), so it is not retried once the
copy reached it, even before its first byte. A failure before the copy
began, such as a remote file that would not open, is retried for every
stream.

The plan's S3-from-AWS-SDK shape is the same as the HTTP `fopen` above
once you've called `\Aws\S3\S3Client::getObject(...)->get('Body')->detach()`
to get the underlying stream resource — no library-side AWS dependency
needed. The same result's `ContentLength` is the `expectedSize`.

> **Verified by Behat:**
> [`s3-stream.feature`](tests/functional/features/s3-stream.feature)
> (round-trips a payload served by the S3Mock fixture),
> [`streaming-progress.feature`](tests/functional/features/streaming-progress.feature)
> (uploadStream from `php://memory`, downloadStream into an in-memory sink).
> **Unit tests:** [`StreamingAndProgressTest`](tests/unit/StreamingAndProgressTest.php),
> [`StreamRetryTest`](tests/unit/StreamRetryTest.php).
> **Runnable:** [`examples/07-stream-from-s3.php`](examples/07-stream-from-s3.php).

## Progress tracking

Implement `IDCT\Networking\Ssh\Progress\ProgressListenerInterface` and
pass it to any transfer:

```php
use IDCT\Networking\Ssh\Progress\ProgressListenerInterface;

final class CliProgressBar implements ProgressListenerInterface
{
    public function started(string $operation, ?int $totalBytes): void
    {
        echo "[$operation] starting ($totalBytes bytes)\n";
    }
    public function progress(int $bytesDone): void
    {
        echo "\r  $bytesDone bytes …";
    }
    public function completed(int $bytesDone): void
    {
        echo "\r  done. $bytesDone bytes.\n";
    }
    public function failed(\Throwable $e): void
    {
        echo "\n  FAILED: " . $e->getMessage() . "\n";
    }
}

$client->upload('/local/big.iso', '/remote/big.iso', progress: new CliProgressBar());
```

Lifecycle contract: `started → progress × N → exactly one of completed | failed`.
The terminator covers the whole operation, so atomic-rename failures fire
`failed()` not a stray `completed()`. SCP transfers do NOT emit events —
ext-ssh2 doesn't expose libssh2's per-chunk callbacks for `scp_send` / `scp_recv`.

To stop a transfer, throw an exception of your own from the listener. The
session stays open, and the `.partial-` file of an upload is deleted. Do not
throw a `ConnectionException`: it would be retried. `close()` in a listener
stops the transfer too, with a `ConnectionException` before the next chunk,
but it leaves the `.partial-` file on the server.

Granularity is bounded by `chunkSize` (default 1 MiB). For finer-grained
bars, tune it:

```php
$client->setChunkSize(64 * 1024);   // 64 KiB chunks → ~16 progress events per MiB
```

> **Verified by Behat:**
> [`streaming-progress.feature`](tests/functional/features/streaming-progress.feature)
> (lifecycle started → progress → completed for "upload", final byte count).
> **Unit tests:** [`StreamingAndProgressTest`](tests/unit/StreamingAndProgressTest.php).
> **Runnable:** [`examples/02-progress.php`](examples/02-progress.php).

## Recursive directory operations

```php
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;

// Upload a local tree, mirroring its layout under /backup/.
$result = $client->uploadDirectory(
    '/local/src',
    '/backup/src',
    onConflict: ConflictPolicy::Skip,        // or Overwrite (default) / Fail
    symlinks:   SymlinkPolicy::Skip,         // or Follow (with cycle detection)
    bestEffort: true,                        // collect failures instead of aborting
);
echo "Uploaded {$result->filesTransferred} files, "
   . "{$result->bytesTransferred} bytes, "
   . count($result->skipped) . " skipped, "
   . count($result->failures) . " failures.\n";

// Mirror it back.
$client->downloadDirectory('/backup/src', '/local/restore');

// Walk arbitrary trees (post-order generator: children before parents).
foreach ($client->walk('/backup') as $entry) {
    echo $entry->path . " ({$entry->type->name})\n";
}

// rm -rf on the remote.
$client->removeDirectoryTree('/backup/obsolete');
```

The result types are immutable `UploadResult` / `DownloadResult` value
objects with `filesTransferred`, `bytesTransferred`, `skipped`, and
`failures` (a `list<DirectoryFailure>` populated only in best-effort
mode). Per-file transfers reuse the existing `upload()` / `download()`
so atomic writes, retries, file-size verification, and progress all
apply on a per-file basis.

`Skip` and `Fail` look for an existing remote file before each upload.
With atomic uploads (the default) they also keep one that another client
creates meanwhile, on a server that refuses to rename onto an existing
file, such as OpenSSH.

`downloadDirectory()` and `walk()` also retry their own remote reads
(listings, entry types, sizes), so an SSH session that drops between two
entries or inside a listing is revived and the tree still arrives whole.
When the retry policy gives up they throw `ConnectionException`; a
best-effort download records the entries it could not reach in
`failures`, never in `skipped`.

`SymlinkPolicy::Follow` on the upload side sends what each link leads to,
under the link's path. A directory that two paths lead to, such as
`releases/1` and a link `current` to it, is uploaded under both. One the
upload is inside already is a cycle (`(dev, ino)` tracking): it is left out
and listed in `skipped` with ` (cycle)` after its path. On the download side,
remote symlink-follow is documented as a deferred feature — the entry is
recorded in `skipped` with a notice log line.
`walk()` with `Follow` does enter symlinked directories, and leaves out a
link to a directory it is inside already, which it tells by the path the
server resolves the link to (`REALPATH`). A server that does not resolve
links there gets them listed as `EntryType::Symlink`, not entered.

> **Verified by Behat:**
> [`directory-ops.feature`](tests/functional/features/directory-ops.feature)
> (nested round-trip + tree removal),
> [`fault-injection.feature`](tests/functional/features/fault-injection.feature)
> (`downloadDirectory()` and `uploadDirectory()` on a session that dropped),
> [`readme.feature → walk() yields nested entries in post-order`](tests/functional/features/readme.feature),
> [`readme.feature → walk() with SymlinkPolicy::Follow enters symlinked directories and ends at a cycle`](tests/functional/features/readme.feature).
> **Unit tests:** [`DirectoryOperationsTest`](tests/unit/DirectoryOperationsTest.php),
> [`Directory/DirectoryPolicyTest`](tests/unit/Directory/DirectoryPolicyTest.php) (ConflictPolicy / SymlinkPolicy / best-effort),
> [`DeadSessionTest`](tests/unit/DeadSessionTest.php) (a session that drops between two entries),
> [`AtomicReplaceTest`](tests/unit/AtomicReplaceTest.php) (a file that appears while `uploadDirectory()` sends ours).
> **Runnable:** [`examples/05-upload-directory.php`](examples/05-upload-directory.php),
> [`examples/06-walk-and-cleanup.php`](examples/06-walk-and-cleanup.php).

## Retry policy

Every transfer, every remote read of `downloadDirectory()` and `walk()`,
and the conflict check and directory creation of `uploadDirectory()` are
wrapped in a `RetryPolicyInterface`. The default is
`ExponentialBackoffRetryPolicy` (5 retries, 200 ms base, 30 s cap, ±30%
jitter). Swap or disable per-client:

```php
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;

$client = new SftpClient(
    enableFileSizeVerification: false,
    ssh2: null,
    retryPolicy: new ExponentialBackoffRetryPolicy(maxRetries: 10, baseMs: 100),
);

// Or swap at runtime.
$client->setRetryPolicy(new NoRetryPolicy());
```

The retry helper:

1. **Never retries** `AuthenticationException`, `ConfigurationException`,
   or `InvalidPathException` — those are caller bugs, not transient. Nor
   `HostKeyVerificationException`: the caller did nothing wrong there, but
   the server showed a host key you do not trust, and a retry is no way
   around that.
2. **Retries** every other `ConnectionException` (transport-level),
   except on a client that has no session: one that never connected, was
   closed, or lost its session in an earlier call (rule 4). Waiting
   cannot help there, so the call fails at once. Call `connect()` first.
3. Retries `TransferException` only on a curated message-fragment
   allowlist (`Failed to copy`, `Unable to open remote`,
   `Could not SCP-download`, `Could not SCP-upload`) — anything else
   indicates real filesystem state and is propagated.
4. Opens a new session, with the stored connect args, when a failed
   attempt left the old one dead (`ping()` says so). It does that after
   the policy's delay, and a reconnect that fails is a failed attempt
   like any other: a server that is away for a moment has all the
   delays of the policy to come back. A rejected login or a refused host
   key at a reconnect ends the call at once. A call that ends on a
   failed reconnect leaves the client without a session until you call
   `connect()` again. A `close()` in a signal handler during the delay or
   the reconnect ends the call at once.
5. Seeks the caller's stream of `uploadStream()` / `downloadStream()`
   back to where it was when the call began before each retry, and
   does not retry a stream that cannot seek back once the failed
   attempt moved it (a pipe: once the copy reached it): the attempt's
   exception is propagated
   ([§ Streaming uploads / downloads](#streaming-uploads--downloads-incl-s3-sources)).

`SftpClient::ping(): bool` is also exposed as a cheap keepalive (it
stats `/` over SFTP and never throws).

To write your own policy:

```php
use IDCT\Networking\Ssh\Exception\SshException;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;

final class MyPolicy implements RetryPolicyInterface
{
    public function nextDelayMs(int $attempt, SshException $lastError): int
    {
        return $attempt > 3 ? 0 : 500;        // 500 ms each, 3 attempts max
    }
}
```

### Request timeout

When a server stops answering and the connection stays open (a frozen
machine, a firewall that drops the packets), a call waits without end:
`timeoutSeconds` covers only the TCP connect, and the retry policy sees no
failure. A request timeout ends that wait:

```php
$client->setRequestTimeout(30);        // seconds; null, the default, waits without end
$client->connect('sftp.example.com');  // a new value holds from the next session on
```

- It needs **ext-ssh2 1.5.0 or later**. With an older one, and for a value
  below 1 or above 2147482 (about 24 days), the setter throws
  `ConfigurationException`.
- `setRequestTimeout()` and `getRequestTimeout()` are on `SftpClient`, not on
  `SftpClientInterface`. Code that is given the interface leaves the limit to
  the place that creates the client.
- The limit is for each request, not for the whole call. A transfer goes on
  for as long as each packet of about 30 KB gets through in time. A call can
  take several times the value before it ends: an upload whose server goes
  silent for good waits about three times before it is sent again.
- After a request without an answer the session counts as dropped, also when
  the server comes back: libssh2 would take the late answer for the answer to
  a later request. A retried call opens a new session and goes on. The calls
  that are never retried (`stat()`, `remove()`, `rename()`,
  `makeDirectory()`, ...) fail until a retried one has done that, or until
  you call `connect()`. `ping()` and `fileExists()` return `false` until then.
- The client tells a missing answer from a refusal by the time it took. A
  refusal that takes longer than the limit costs the session too, and so does
  an SCP transfer that fails after more than that. In every other transfer
  the time spent on the local file or stream does not count.
- A login without an answer is an `AuthenticationException` that says so. It
  is not retried, because the server can count it as a failed login.
- Values below 10 are for fast lines only: at 4 KiB/s a limit of 4 ended
  healthy transfers in both directions, and with 10 they arrived. A server
  that is slow to answer a login needs more.
- Two waits have no limit: the SSH handshake inside `connect()` (a server
  that accepts the connection and then sends nothing), and the output of the
  command that `ShellSumRemoteHasher` runs, which is silent for as long as
  the server hashes. `close()` on a silent session can wait once as well.

> **Verified by Behat:**
> [`fault-injection.feature`](tests/functional/features/fault-injection.feature)
> (latency + bandwidth-cap toxics: retry holds up under real adversity;
> an upload whose first two reconnects are refused arrives; with a request
> timeout, an upload whose server goes silent arrives, a late answer is not
> taken for another one, and a slow line is not taken for a silent server),
> [`readme.feature → setRetryPolicy(NoRetryPolicy) at runtime takes effect`](tests/functional/features/readme.feature),
> [`readme.feature → ping() returns true on a healthy session`](tests/functional/features/readme.feature),
> [`readme.feature → ping() returns false after close()`](tests/functional/features/readme.feature).
> **Unit tests:** [`RetryWiringTest`](tests/unit/RetryWiringTest.php),
> [`DeadSessionTest`](tests/unit/DeadSessionTest.php) (a session that drops, a server that is away),
> [`RequestTimeoutTest`](tests/unit/RequestTimeoutTest.php) (each request of each call without an answer),
> [`ExponentialBackoffRetryPolicyTest`](tests/unit/ExponentialBackoffRetryPolicyTest.php),
> [`NoRetryPolicyTest`](tests/unit/NoRetryPolicyTest.php),
> [`StreamRetryTest`](tests/unit/StreamRetryTest.php).
> **Runnable:** [`examples/04-retry-policy.php`](examples/04-retry-policy.php).

## Checksum verification

For end-to-end integrity beyond size verification, plug a
`RemoteHasherInterface` implementation:

```php
use IDCT\Networking\Ssh\Checksum\ShellSumRemoteHasher;
use IDCT\Networking\Ssh\Checksum\RedownloadRemoteHasher;

// Option 1: run `sha256sum` on the server (needs shell access).
$client->setRemoteHasher(new ShellSumRemoteHasher('sha256', 'sha256sum'));

// Option 2: re-download the file and hash it locally
// (no server dependency, but doubles transfer time).
$client->setRemoteHasher(new RedownloadRemoteHasher('sha256'));

// All subsequent upload / resumeUpload / download / resumeDownload
// transfers now compare local + remote digests after the transfer and
// throw TransferException on mismatch.
$client->upload('/local/critical.bin', '/remote/critical.bin');
```

Uploads are compared before the file is moved onto the destination, so a
file that fails is never there, and an existing file stays as it was. The
hasher is given the path of the partial (`.{basename}.partial-{uuid}` or
`.{basename}.resume`, in the destination's directory). With
[atomic uploads](#atomic-uploads--resume) off, `upload()` writes the
destination itself: it is compared there, and a wrong file stays.

`resumeDownload()` also compares a file that is already complete. That is
one hash per call; with `RedownloadRemoteHasher` it is a full download
into a temporary file.

> **Verified by Behat:**
> [`readme.feature → RedownloadRemoteHasher passes on a clean round-trip`](tests/functional/features/readme.feature),
> [`readme.feature → Resuming a finished download with a RedownloadRemoteHasher compares it with the remote file`](tests/functional/features/readme.feature),
> [`needs-shell.feature → ShellSumRemoteHasher verifies a clean round-trip using sha256sum`](tests/functional/features/needs-shell.feature)
> (runs against the OpenSSH fixture only — see Operations note).
> **Unit tests:** [`Checksum/RemoteHasherTest`](tests/unit/Checksum/RemoteHasherTest.php).

## Prefixes

```php
$client->setLocalPrefix('/var/local/inbox/');
$client->setRemotePrefix('/uploads/');

$client->upload('/var/sources/report.csv');                   // → /uploads/report.csv (basename)
$client->upload('/var/sources/report.csv', 'q3/report.csv');  // → /uploads/q3/report.csv
$client->upload('/var/sources/report.csv', '/abs/dest.csv');  // → /abs/dest.csv (absolute bypasses prefix)
```

`setRemotePrefix` applies to the remote path of `upload()`, `uploadStream()`,
`resumeUpload()`, `scpUpload()`, `uploadDirectory()` (its directories, its
conflict check and its files), `remove()` and both sides of `rename()` (the
original 0.x applied it only to the source of `rename()` — that was bug B6,
fixed in 1.0). Every other method takes its remote path as given.

A remote path that is still relative after the prefix is applied (no
prefix set, or a relative prefix such as `incoming/`) is relative to the
**login directory**: the directory the server starts the SFTP session
in. That is the user's home directory on a stock OpenSSH server, and `/`
in a chroot that has no home directory inside it. `sftp(1)` reads
relative paths the same way. It holds for transfers, listings and
`fileExists()` as well as for `stat()`, `rename()`, `remove()` and
`makeDirectory()`; for the calls that take the prefix, a relative
prefix `incoming/` means `<login directory>/incoming/`. Absolute paths
are used as given. The
client asks the server for the login directory (SFTP `REALPATH .`) once
per session, at the first relative path; when the server does not answer
with an absolute path, the call fails with `ConnectionException`
(`fileExists()` returns `false` instead).

Every remote path (with or without a prefix) goes through `PathValidator`
before any SFTP call. Rejected inputs: null bytes (`\0`), CR/LF and other
C0/C1 control characters, `.` / `..` components, paths over 4096 bytes by
default. Absolute paths bypass the configured remote prefix rather than
concatenating to it (T6 contract); the joined result is re-validated so
attackers can't smuggle traversal *through* the prefix.

> **Verified by Behat:**
> [`malicious-paths.feature`](tests/functional/features/malicious-paths.feature)
> (T1 traversal / T3 CR-LF / T4 length / T5 dot-component / T6 prefix bypass against the live atmoz/sftp container),
> [`readme.feature → setRemotePrefix applies to relative paths`](tests/functional/features/readme.feature),
> [`readme.feature → an absolute remote path bypasses the remote prefix (T6 contract)`](tests/functional/features/readme.feature),
> [`readme.feature → a relative remote path names the same file for every call`](tests/functional/features/readme.feature),
> [`readme.feature → uploadDirectory with a remote prefix makes its directories under the prefix`](tests/functional/features/readme.feature).
> **Unit tests:** [`PathValidatorTest`](tests/unit/PathValidatorTest.php) + [`Path/PathValidatorPropertyTest`](tests/unit/Path/PathValidatorPropertyTest.php) (T2 null-byte and other byte-level cases — `.feature` files can't carry those bytes literally),
> [`RelativeRemotePathTest`](tests/unit/RelativeRemotePathTest.php) (relative paths and the login directory), [`UploadDirectoryRemotePrefixTest`](tests/unit/UploadDirectoryRemotePrefixTest.php) (uploadDirectory() under a remote prefix, and the other methods' reach).

The local prefix applies to the local **destination** of the download
calls only: `download()`, `resumeDownload()`, `scpDownload()` (the local
name, or the remote basename it defaults to) and `downloadDirectory()`
(`$localDir`). A relative local path gets the prefix prepended verbatim,
with no separator added, so end a directory prefix with `/`; an absolute
one (starting with `/`) is used as given. An upload's local path
(`upload()`, `resumeUpload()`, `scpUpload()`, `uploadDirectory()`) never
takes the prefix: a relative one is relative to PHP's working directory.

```php
$client->setLocalPrefix('/var/local/inbox/');

$client->download('/uploads/report.csv');                     // → /var/local/inbox/report.csv (basename)
$client->download('/uploads/report.csv', 'q3/report.csv');    // → /var/local/inbox/q3/report.csv
$client->download('/uploads/report.csv', '/tmp/report.csv');  // → /tmp/report.csv (absolute bypasses prefix)
$client->downloadDirectory('/uploads/q3', 'q3');              // → /var/local/inbox/q3/...
$client->upload('report.csv', '/uploads/report.csv');         // reads ./report.csv, not /var/local/inbox/report.csv
```

> **Unit tests:** [`LocalPrefixTest`](tests/unit/LocalPrefixTest.php).

## Error handling

All errors are typed exceptions extending `IDCT\Networking\Ssh\Exception\SshException`
(itself a `RuntimeException`):

| Exception                    | When                                          |
|------------------------------|-----------------------------------------------|
| `ConfigurationException`     | Missing credentials, bad mode, invalid key path, a fingerprint pin of the wrong shape or one the loaded ext-ssh2 cannot compute, a request timeout below 1, above 2147482 seconds or without ext-ssh2 1.5.0, a local directory that `uploadDirectory()` cannot read |
| `ConnectionException`        | TCP/handshake failure, unreadable host key, no SFTP session yet, login directory not reported, dropped session that was not restored |
| `HostKeyVerificationException` | The server's host key was refused: fingerprint mismatch, `known_hosts` mismatch, unknown host under `UnknownHostPolicy::Reject` (extends `ConnectionException`) |
| `AuthenticationException`    | `ssh2_auth_*` rejected the credentials, or got no answer within the request timeout |
| `TransferException`          | Upload / download / SCP failure               |
| `RemoteFilesystemException`  | Remote stat / mkdir / rmdir / rename / unlink / list failure |
| `InvalidPathException`       | Path validation rejected the input (extends `ConfigurationException`) |

```php
use IDCT\Networking\Ssh\Exception;

try {
    $client->download('/data/big.bin', '/local/big.bin');
} catch (Exception\HostKeyVerificationException $e) {
    // refused host key: alert, do not reconnect (a ConnectionException too, so catch it first)
} catch (Exception\ConnectionException) {
    // reconnect
} catch (Exception\TransferException $e) {
    // log, alert, retry
} catch (Exception\SshException $e) {
    // anything else from this library — single SshException root grabs all of them
}
```

> **Verified by Behat:** [`readme.feature → Every library error is caught by the SshException root`](tests/functional/features/readme.feature).
> **Unit tests:** [`Exception/ExceptionHierarchyTest`](tests/unit/Exception/ExceptionHierarchyTest.php).

## Logging

```php
$client->setLogger(new Monolog\Logger('sftp'));
$client->setLogContext(['request_id' => 'abc-123', 'tenant' => 'acme']);
```

`SftpClient` implements `Psr\Log\LoggerAwareInterface` (defaults to `NullLogger`).
Every record carries a `correlation_id` (per-connection 16-char hex), `host`,
and `port` for downstream log aggregation. A lint test
([`tests/unit/LoggerRedactionLintTest.php`](tests/unit/LoggerRedactionLintTest.php))
fails the build if any source line contains `password` / `passphrase` near a
log call.

> **Verified by Behat:** [`readme.feature → setLogContext merges static fields into every record`](tests/functional/features/readme.feature)
> (asserts every captured record carries the caller-supplied `tenant` + `request_id` keys plus the auto-injected `correlation_id`).
> **Unit tests:** [`LoggerIntegrationTest`](tests/unit/LoggerIntegrationTest.php).

## Examples

Runnable scripts live in [`examples/`](examples/). They connect to the
dockerised SFTP fixture used by the Behat suite — see
[`examples/README.md`](examples/README.md) for the one-line bring-up
command.

> **Verified by Behat:** The "Verified by Behat" callouts under each
> section point at the specific scenario(s) backing the example. The
> README-mirroring scenarios live in
> [`readme.feature`](tests/functional/features/readme.feature); per-area
> behaviour matrices live alongside (`ops.feature`,
> `directory-policies.feature`, etc.). One small subset —
> [`needs-shell.feature`](tests/functional/features/needs-shell.feature)
> covering `scpUpload` / `scpDownload` / `ShellSumRemoteHasher` — runs
> only against the OpenSSH fixture (port 2223): the default atmoz/sftp
> fixture is chrooted to `internal-sftp`, so it can't exec `scp` or
> `sha256sum`. CI runs both backends.

| # | Script | What it shows |
|---|---|---|
| 01 | [`01-basic.php`](examples/01-basic.php) | Round-trip a file via SFTP |
| 02 | [`02-progress.php`](examples/02-progress.php) | CLI progress bar via `ProgressListenerInterface` |
| 03 | [`03-resume-upload.php`](examples/03-resume-upload.php) | Abort an upload mid-stream and resume |
| 04 | [`04-retry-policy.php`](examples/04-retry-policy.php) | Plug a custom `RetryPolicyInterface` and retry a failed first `connect()` |
| 05 | [`05-upload-directory.php`](examples/05-upload-directory.php) | Recursive upload with `ConflictPolicy::Skip` |
| 06 | [`06-walk-and-cleanup.php`](examples/06-walk-and-cleanup.php) | `walk()` + `removeDirectoryTree()` |
| 07 | [`07-stream-from-s3.php`](examples/07-stream-from-s3.php) | `uploadStream` an HTTP object served by an S3 server |

## Upgrading from 0.x

| 0.x                                           | 1.x                                          |
|-----------------------------------------------|----------------------------------------------|
| `new AuthMode::PASSWORD` (class const)        | `AuthMode::Password` (`enum` under `Auth\`)  |
| `new Credentials(); ->setMode(); ->setUsername(); …` | `Credentials::withPassword($u, $p)` etc.  |
| `\Exception` everywhere                       | typed `Exception\*` hierarchy under one `SshException` root |
| `$client->connect($host, $port)`              | same, plus `timeoutSeconds`, `expectedFingerprint`, `fingerprintAlgorithm`, `fingerprintEncoding`, `knownHostsFile`, `onUnknownHost`, `securityProfile` |
| `Credentials::withPublicKey(...)` accepted any string | now validates that the key files exist |
| `rename($from, $to)` applied prefix only to `$from` | applies prefix to both sides            |
| `getFileList()` returned `.` and `..`         | filtered by default; `includeDotEntries: true` to keep |
| `close()` ran `ssh2_exec($conn, 'logout')` (broken) | uses `ssh2_disconnect()`               |
| Upload landed bytes directly at the destination | atomic `.partial-{uuid}` + rename by default |

Class moves: everything under `IDCT\Networking\Ssh\…` is now grouped
by domain (`Auth\`, `HostKey\`, `Retry\`, `Path\`, `Progress\`, `Ssh2\`,
`Directory\`, `KnownHosts\`, `Checksum\`, `Security\`). The
[`CHANGELOG.md`](CHANGELOG.md) "P1 (revised)" section has the full
old→new FQN table.

See [`CHANGELOG.md`](CHANGELOG.md) for the per-version history. 1.0
bundles the original modernization pass (bug-fix list `B1`–`B12`,
security baseline `S1`–`S5`) with the production-grade feature work
(`P1`–`P11`) — atomic transfers, resume, recursive directory ops,
streaming, progress, retry, known-hosts, and opt-in checksums.

## Development

```bash
composer install
composer qa                   # cs check + phpstan + phpunit
composer cs-fix               # apply CS fixes
composer stan                 # phpstan level max
composer test                 # phpunit (100% line coverage gate)
composer infection            # mutation testing (gates in infection.json5)
tests/functional/bin/up       # start dockerised SFTP fixtures (atmoz + openssh + S3Mock + toxiproxy)
composer behat                # run Behat against the fixture
SFTP_PORT=2223 composer behat # run the same suite against OpenSSH 9.x
tests/functional/bin/down     # stop fixture
```

CI runs PHP 8.2 / 8.3 / 8.4 across both atmoz and OpenSSH 9.x backends in
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). The unit-test
coverage gate enforces **100% line coverage** on every file except
`src/Ssh2/Ssh2Functions.php` (the thin ext-ssh2 delegation layer covered
by Behat).

## License

MIT — see `LICENSE`.

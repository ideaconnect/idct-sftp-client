<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh;

use IDCT\Networking\Ssh\Auth\AuthFailureRateLimiter;
use IDCT\Networking\Ssh\Auth\CredentialsInterface;
use IDCT\Networking\Ssh\Auth\CredentialsLoaderInterface;
use IDCT\Networking\Ssh\Checksum\RemoteHasherInterface;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\RemoteEntry;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\AuthenticationException;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\ConnectionException;
use IDCT\Networking\Ssh\Exception\HostKeyVerificationException;
use IDCT\Networking\Ssh\Exception\InvalidPathException;
use IDCT\Networking\Ssh\Exception\RemoteFilesystemException;
use IDCT\Networking\Ssh\Exception\SshException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;
use IDCT\Networking\Ssh\KnownHosts\UnknownHostPolicy;
use IDCT\Networking\Ssh\Progress\ProgressListenerInterface;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\Security\SecurityProfile;

/**
 * Public contract for the SFTP client.
 *
 * Exists so callers can swap in a fake / in-memory implementation in tests,
 * or bind a different transport (e.g., a phpseclib backend) without
 * rewriting consumer code. Every method documented to throw raises a
 * {@see SshException} subclass; `catch (SshException $e)` grabs anything
 * this library can raise.
 */
interface SftpClientInterface
{
    /**
     * Install a static credentials object used for every {@see connect()}
     * call. Mutually exclusive with {@see setCredentialsLoader()}: setting
     * one clears the other.
     */
    public function setCredentials(CredentialsInterface $credentials): self;

    /**
     * Return the static credentials installed via {@see setCredentials()},
     * or `null` if none are set (either because a loader is in use or
     * because no credentials have been configured yet).
     */
    public function getCredentials(): ?CredentialsInterface;

    /**
     * Per-host credentials resolution. Mutually exclusive with
     * {@see setCredentials()}: setting one clears the other. Use this
     * to plug Vault / Secrets Manager / etc. without the client
     * knowing about the source.
     */
    public function setCredentialsLoader(CredentialsLoaderInterface $loader): self;

    /**
     * Return the credentials loader installed via
     * {@see setCredentialsLoader()}, or `null` if none is set (either
     * because static credentials are in use or because nothing has
     * been configured yet).
     */
    public function getCredentialsLoader(): ?CredentialsLoaderInterface;

    /**
     * Optional in-process auth-failure backoff. Pass `null` to disable.
     */
    public function setAuthFailureRateLimiter(?AuthFailureRateLimiter $limiter): self;

    /**
     * Return the auth-failure rate limiter installed via
     * {@see setAuthFailureRateLimiter()}, or `null` if disabled.
     */
    public function getAuthFailureRateLimiter(): ?AuthFailureRateLimiter;

    /**
     * Prefix for the LOCAL destination of the download calls:
     * {@see download()}, {@see resumeDownload()} and {@see scpDownload()}
     * (the local name, or the remote basename it defaults to) and
     * {@see downloadDirectory()} (`$localDir`). A relative local path gets
     * the prefix prepended verbatim, with no separator added (`/tmp/local-`
     * and `x.bin` give `/tmp/local-x.bin`); an absolute one (starting with
     * `/`) bypasses the prefix. An upload's local source
     * ({@see upload()}, {@see resumeUpload()}, {@see scpUpload()},
     * {@see uploadDirectory()}) never takes the prefix: it is used as
     * given. Pass `''` to disable.
     */
    public function setLocalPrefix(string $prefix): self;

    /**
     * Return the current local path prefix, or `''` if none is set.
     */
    public function getLocalPrefix(): string;

    /**
     * Prefix prepended to the remote path of {@see upload()},
     * {@see uploadStream()}, {@see resumeUpload()}, {@see scpUpload()},
     * {@see uploadDirectory()} (its directories, its conflict check and
     * its files), {@see remove()} and both sides of {@see rename()}.
     * Every other method takes its remote path as given. Absolute paths
     * (those starting with `/`) bypass the prefix. Pass `''` to disable.
     */
    public function setRemotePrefix(string $prefix): self;

    /**
     * Return the current remote path prefix, or `''` if none is set.
     */
    public function getRemotePrefix(): string;

    /**
     * Enable post-transfer size verification. After every upload and
     * download the client stats both ends and raises
     * {@see TransferException} if the byte counts differ. Costs one extra
     * stat round-trip per file; on by default.
     */
    public function enableFileSizeVerification(): self;

    /**
     * Disable post-transfer size verification. Use when the remote
     * filesystem is known to misreport sizes (some FUSE backings, certain
     * S3 gateways) or when the overhead matters more than the safety net.
     */
    public function disableFileSizeVerification(): self;

    /**
     * Atomic uploads: write to a hidden `.partial-{uuid}` sibling first, then
     * rename onto the final path. Enabled by default.
     *
     * A stock OpenSSH server refuses to rename onto an existing file. When
     * that rename fails and the destination is a regular file, the client
     * moves it to a hidden `.{basename}.backup-{hex}` sibling, renames the
     * partial into place and deletes the backup. The destination is missing
     * for that moment but never half-written; if the process dies in
     * between, the old file is in the backup. When the second rename fails,
     * the backup is moved back. A directory at the destination is never
     * replaced, and a refused rename is not retried. A session that drops
     * at the first rename is not a refusal, and is retried. A drop at a
     * later rename is a {@see TransferException} that names the places
     * where the old file can be, and is not retried.
     * {@see uploadDirectory()} moves a file aside only under
     * `ConflictPolicy::Overwrite`.
     *
     * SCP transfers are never atomic regardless of this flag — SCP is a
     * one-shot push with no rename step.
     */
    public function enableAtomicUploads(): self;

    /**
     * Disable atomic uploads — bytes go straight to the final remote path
     * with no `.partial` sibling. For servers where rename does not work at
     * all; a server that only refuses to rename onto an existing file is
     * handled with atomic uploads on (see {@see enableAtomicUploads()}). A
     * crashed upload under this mode leaves a truncated file at the
     * destination.
     */
    public function disableAtomicUploads(): self;

    /**
     * Return whether atomic uploads are currently enabled. Default: true.
     */
    public function getAtomicUploads(): bool;

    /**
     * Bytes per fread/fwrite during stream copies. Defaults to 1 MiB; 8 MiB
     * can be dramatically faster on high-latency / high-bandwidth links.
     * Must be at least 1.
     *
     * @throws ConfigurationException
     */
    public function setChunkSize(int $bytes): self;

    /**
     * Return the current stream-copy chunk size in bytes. Default: 1 MiB.
     */
    public function getChunkSize(): int;

    /**
     * Open a session, in place of the one the client had. A connect() that
     * fails leaves the client without a session: a transfer call after it
     * throws {@see ConnectionException} at once, and so does the transfer
     * whose progress listener made the call. Only one that is refused
     * before it connects (a pin of the wrong shape, one the loaded ext-ssh2
     * cannot check, a credentials loader that throws) leaves the client as
     * it was.
     *
     * @param int|null $timeoutSeconds Limit for the TCP connect of each
     *     attempt, reconnects included. It does not cover the name lookup
     *     before it, nor what comes after it: the SSH handshake, the login
     *     and later calls. `null` (the default) and a negative value leave
     *     it to PHP's `default_socket_timeout` (60 seconds unless
     *     configured). The limit is set through that option, for the time
     *     of the connect only. Where a script cannot change it
     *     (`php_admin_value`, `ini_set()` disabled), its configured value
     *     is the limit.
     * @param string|null $expectedFingerprint Pin the server's host key: the
     *     digest of its key blob in `$fingerprintAlgorithm`, checked before
     *     authentication starts. With {@see FingerprintEncoding::Hex}: 32, 40
     *     or 64 hex digits (MD5, SHA-1, SHA-256) in any letter case, with
     *     optional `:` separators and one optional leading label of the
     *     algorithm (`MD5:`, `SHA1:`, `SHA256:`). With
     *     {@see FingerprintEncoding::Raw}: exactly 16, 20 or 32 bytes,
     *     compared byte for byte. OpenSSH's `SHA256:<base64>` form
     *     (`ssh-keygen -l`) is not accepted. A mismatch disconnects and raises
     *     {@see HostKeyVerificationException}, without a retry.
     * @param FingerprintAlgorithm $fingerprintAlgorithm Hash of `$expectedFingerprint`.
     *     The default, {@see FingerprintAlgorithm::Sha256}, needs ext-ssh2
     *     1.6.1 or later; with an older ext-ssh2 a SHA-256 pin raises
     *     {@see ConfigurationException} before any session is opened (pin
     *     with {@see FingerprintAlgorithm::Sha1} there).
     * @param FingerprintEncoding $fingerprintEncoding Encoding of `$expectedFingerprint`.
     * @param string|null $knownHostsFile When set, the server's host key is
     *     verified against this file (OpenSSH `known_hosts` format, plus the
     *     library's own `sha1-fpr` TOFU entries). Mismatch always raises
     *     {@see HostKeyVerificationException}, without a retry; unknown hosts
     *     follow `$onUnknownHost`.
     * @param UnknownHostPolicy $onUnknownHost What to do when the host is
     *     not in `$knownHostsFile`. Default `Reject` raises
     *     {@see HostKeyVerificationException}, without a retry;
     *     `TrustOnFirstUse` appends the new fingerprint and proceeds.
     * @param SecurityProfile|null $securityProfile Cipher / MAC / KEX /
     *     host-key allow-list preset. `null` (default) and
     *     {@see SecurityProfile::Compatible} both leave the libssh2 defaults
     *     untouched; {@see SecurityProfile::Modern} restricts to
     *     post-2014 algorithms; {@see SecurityProfile::Legacy} permits weak
     *     algorithms (logged at notice level).
     *
     * @throws ConfigurationException credentials not set, a pin of the wrong shape,
     *     an algorithm the loaded ext-ssh2 cannot compute
     * @throws HostKeyVerificationException fingerprint mismatch, known-hosts mismatch,
     *     unknown host under Reject policy (a ConnectionException that is never retried)
     * @throws ConnectionException tcp/handshake failure, unreadable host key, no SFTP subsystem,
     *     a signal handler closed the client
     * @throws AuthenticationException auth rejected
     */
    public function connect(
        string $host,
        int $port = 22,
        ?int $timeoutSeconds = null,
        ?string $expectedFingerprint = null,
        FingerprintAlgorithm $fingerprintAlgorithm = FingerprintAlgorithm::Sha256,
        FingerprintEncoding $fingerprintEncoding = FingerprintEncoding::Hex,
        ?string $knownHostsFile = null,
        UnknownHostPolicy $onUnknownHost = UnknownHostPolicy::Reject,
        ?SecurityProfile $securityProfile = null,
    ): self;

    /**
     * Tear down the SSH session and release the underlying SFTP handle.
     * Idempotent — safe to call on a never-connected or already-closed
     * client. After close() a transfer call throws
     * {@see ConnectionException} at once, without a retry: call
     * {@see connect()} again first.
     *
     * Called while a transfer runs, from its progress listener or from a
     * signal handler, close() stops that transfer: the transfer call throws
     * {@see ConnectionException} before the next chunk, and the session ends
     * after it. An upload stopped in the middle of the copy leaves its
     * `.partial-` file on the server. Throwing from the listener does not
     * (see {@see ProgressListenerInterface}).
     *
     * A signal handler can also call close() while another call runs.
     * {@see getFileList()}, {@see walk()} and {@see removeDirectoryTree()}
     * then stop and throw {@see ConnectionException}, unless nothing was
     * left to read. removeDirectoryTree() leaves the rest of the tree
     * there, and stops even when the handler connects again. remove(),
     * rename(), fileExists(), stat(), makeDirectory(), removeDirectory() and
     * ping() finish once their first request is out. The session ends after
     * the call.
     *
     * The same holds while {@see connect()} opens a session or waits for its
     * next attempt, and while a call waits to reconnect after its session
     * dropped: it makes no further attempt and throws
     * {@see ConnectionException}. When the handler also connects again, the
     * call goes on over that session.
     */
    public function close(): self;

    /**
     * Cheap liveness probe — stat the remote root via SFTP. Useful as a
     * keepalive or to detect a session that died between operations (the
     * client uses it internally for lazy reconnect; callers can use it for
     * application-level health checks).
     *
     * Returns false on any failure (no session, stat denied, network error)
     * without throwing — by contract this method NEVER raises.
     */
    public function ping(): bool;

    /**
     * Install a retry policy used to wrap connect / upload / download /
     * scpUpload / scpDownload, the remote reads of
     * {@see downloadDirectory()} and {@see walk()}, and the conflict check
     * and directory creation of {@see uploadDirectory()}. Default is
     * {@see ExponentialBackoffRetryPolicy} with sensible defaults; pass
     * {@see NoRetryPolicy} to opt out of automatic retries entirely.
     */
    public function setRetryPolicy(RetryPolicyInterface $policy): self;

    /**
     * Return the active retry policy. Always non-null — defaults to
     * {@see ExponentialBackoffRetryPolicy} when none was installed.
     */
    public function getRetryPolicy(): RetryPolicyInterface;

    /**
     * Install an opt-in server-side checksum verifier. When set, every
     * {@see upload()}, {@see resumeUpload()}, {@see download()}, and
     * {@see resumeDownload()} (a file that is already complete included)
     * computes both ends' digests and throws {@see TransferException}
     * on mismatch. Pass `null` to disable (the default). Stream-based
     * transfers ({@see uploadStream()} / {@see downloadStream()}) are NOT
     * verified — the source / sink is consumed by the time the hash
     * would run.
     *
     * Uploads are compared before the file is moved onto the destination,
     * so one that fails is never there. The hasher is given the path of
     * the partial, a hidden file in the destination's directory. With
     * atomic uploads off, {@see upload()} writes the destination itself:
     * the hasher is given that path, and a wrong file stays there.
     */
    public function setRemoteHasher(?RemoteHasherInterface $hasher): self;

    /**
     * Return the active checksum verifier, or `null` if none is
     * installed.
     */
    public function getRemoteHasher(): ?RemoteHasherInterface;

    /**
     * Replace the caller-side static log context merged into every
     * record emitted by the client. The keys `correlation_id`,
     * `host`, and `port` are reserved — entries with those keys are
     * stripped and overwritten by the client itself.
     *
     * @param array<string, mixed> $context
     */
    public function setLogContext(array $context): self;

    /**
     * Return the currently-installed log context (empty array if none
     * was set). The reserved keys (`correlation_id`, `host`, `port`)
     * never appear here — they're injected per-record.
     *
     * @return array<string, mixed>
     */
    public function getLogContext(): array;

    /**
     * Download `$remoteFilePath` to a local file. The remote prefix is
     * not applied; a relative `$remoteFilePath` is relative to the
     * login directory (the directory the server starts the SFTP session
     * in), an absolute one is used as given. The local file name
     * defaults to the remote file's basename.
     *
     * A relative local name (or that default) gets the local prefix
     * prepended (see {@see setLocalPrefix()}); an absolute one is used as
     * given.
     *
     * @throws TransferException
     * @throws ConnectionException the session was found dropped before the copy and was not
     *     restored, or the server did not report the login directory a relative path needs
     */
    public function download(
        string $remoteFilePath,
        ?string $localFileName = null,
        ?ProgressListenerInterface $progress = null,
    ): self;

    /**
     * Resume an interrupted download by appending to an existing local file.
     * If `$offset` is null, the client stats the local file and resumes from
     * its current size; if the local file is missing or empty, this behaves
     * as a fresh download.
     *
     * An explicit `$offset` needs a local file of at least that size. A
     * longer file is cut back to the offset before the copy, so what was
     * past it is downloaded again.
     *
     * No-op (and returns successfully) when the offset and the local size
     * both match the remote size — safe to call after a previous successful
     * resume. With a remote hasher (see {@see setRemoteHasher()}) the no-op
     * compares the digests first and throws on a mismatch. The file stays,
     * so every further call throws too, until `$offset` 0 downloads it
     * again.
     *
     * @throws TransferException stream copy / open / seek failed, or a longer local file could not be truncated
     * @throws ConfigurationException negative offset, or offset beyond the remote file or beyond the local file
     * @throws ConnectionException the session was found dropped before the copy and was not
     *     restored, or the server did not report the login directory a relative path needs
     */
    public function resumeDownload(
        string $remoteFilePath,
        string $localFileName,
        ?int $offset = null,
        ?ProgressListenerInterface $progress = null,
    ): self;

    /**
     * Upload a local file. The remote name defaults to the local file's
     * basename and is joined to the remote prefix (an absolute name
     * bypasses the prefix). A result that is still relative is relative
     * to the login directory (the directory the server starts the SFTP
     * session in); an absolute one is used as given.
     *
     * `$localFilePath` is used as given: the local prefix does not apply
     * to it (see {@see setLocalPrefix()}).
     *
     * @throws TransferException
     * @throws ConnectionException the session was found dropped at the size check or at the
     *     first rename and was not restored, or the server did not report the login directory a relative path needs
     */
    public function upload(
        string $localFilePath,
        ?string $remoteFileName = null,
        ?ProgressListenerInterface $progress = null,
    ): self;

    /**
     * Resume an interrupted upload by appending to a deterministic
     * `.{basename}.resume` sibling. If `$offset` is null, the client stats
     * the partial and resumes from its current size — pass an explicit
     * offset only when you have authoritative external knowledge.
     *
     * With an offset above 0 the partial must hold at least that many
     * bytes and no more than the local file. Anything else is refused
     * before a byte is sent; `offset: 0` uploads the whole file again.
     * The client reads the partial's size from the open file: a server
     * that refuses that request is not checked.
     *
     * Failures preserve the partial so the next call can pick up where this
     * one left off (contrast with {@see upload()} atomic mode, which deletes
     * its partial on failure, where the server can still be reached). A
     * checksum mismatch is the exception (see {@see setRemoteHasher()}): the
     * partial is deleted, and the next call without an offset sends the
     * whole file. With an offset above 0 that call is a
     * {@see TransferException}, as there is no partial to resume. A partial
     * that cannot be deleted stays and is logged at warning.
     *
     * @throws TransferException stream copy / open / rename failed
     * @throws ConfigurationException negative offset, offset beyond the local file or beyond the
     *     partial, or a partial longer than the local file
     * @throws ConnectionException the session was found dropped at the size check or at the
     *     first rename and was not restored, or the server did not report the login directory a relative path needs
     */
    public function resumeUpload(
        string $localFilePath,
        string $remoteFileName,
        ?int $offset = null,
        ?ProgressListenerInterface $progress = null,
    ): self;

    /**
     * Stream-source upload. Reads from any open PHP resource (file handle,
     * php://memory, S3 stream wrapper, custom user stream) and writes to
     * the remote path. Honors the atomic-uploads flag the same way as
     * {@see upload()}.
     *
     * Pass a blocking stream. A read that finds no data ready before the
     * end of `$stream` is a {@see \IDCT\Networking\Ssh\Exception\TransferException}
     * and is not retried. A non-blocking stream gives such a read when its
     * next bytes have not arrived yet: `stream_set_blocking($stream, true)`
     * before the call avoids it. The stream of `ssh2_exec()` is
     * non-blocking until it is switched. With ext-ssh2 before 1.6.0 an
     * early read from it fails instead, and a retry follows the rules below.
     *
     * A retry starts again where `$stream` was when the call began: the
     * client seeks it back to that position. A stream that cannot seek
     * back (an HTTP or S3 body, a socket) is not retried once the
     * failed attempt read a byte from it, and a pipe (`ftell()` is false
     * on it: `STDIN` behind a shell pipe, a FIFO) is not retried once
     * the copy reached it; the caller gets that attempt's exception, as
     * with {@see \IDCT\Networking\Ssh\Retry\NoRetryPolicy}. A failure
     * before the copy began, such as a remote file that would not open,
     * is retried as before.
     *
     * @param resource $stream
     * @param int|null $expectedSize the bytes from the current position of
     *     `$stream` to its end. A copy of another length is a
     *     TransferException. Give it for an HTTP or S3 body: PHP reports a
     *     normal end when the server closes the connection early.
     * @throws TransferException stream copy / open / rename failed, `$stream`
     *     had no data ready before its end, or the number of bytes copied is
     *     not `$expectedSize`
     * @throws ConfigurationException $stream is not a resource, or
     *     $expectedSize is negative
     * @throws ConnectionException the session was found dropped at the first rename and was
     *     not restored, or the server did not report the login directory a relative path needs
     */
    public function uploadStream(
        mixed $stream,
        string $remoteFilePath,
        ?int $expectedSize = null,
        ?ProgressListenerInterface $progress = null,
    ): self;

    /**
     * Stream-sink download. Writes the remote file's contents to any open
     * PHP resource. Returns the number of bytes written.
     *
     * A retry starts again where `$stream` was when the call began: the
     * client seeks it back to that position, so the sink holds the file
     * once. A sink that cannot seek back (a socket, or a stream opened in
     * append mode, `'a'` or `'a+'`, which writes at its end after any
     * seek) is not retried once the failed attempt wrote a byte to it,
     * and a pipe (`ftell()` is false on it: `STDOUT` into a shell pipe,
     * a FIFO) is not retried once the copy reached it; the caller gets
     * that attempt's exception, as with
     * {@see \IDCT\Networking\Ssh\Retry\NoRetryPolicy}. A failure before
     * the copy began, such as a remote file that would not open, is
     * retried as before.
     *
     * @param resource $stream
     * @return int<0, max>
     * @throws TransferException stream copy / open failed
     * @throws ConfigurationException $stream is not a resource
     * @throws ConnectionException the session was found dropped before the copy and was not
     *     restored, or the server did not report the login directory a relative path needs
     */
    public function downloadStream(
        string $remoteFilePath,
        mixed $stream,
        ?ProgressListenerInterface $progress = null,
    ): int;

    /**
     * @throws TransferException
     * @throws ConnectionException the session was found dropped before the copy and was not restored
     */
    public function scpDownload(string $remoteFilePath, ?string $localFileName = null): self;

    /** @throws TransferException */
    public function scpUpload(string $localFilePath, ?string $remoteFileName = null): self;

    /** @throws RemoteFilesystemException */
    public function remove(string $remoteFilePath): self;

    /** @throws RemoteFilesystemException */
    public function rename(string $remoteFilePath, string $newRemoteFilePath): self;

    /**
     * Names in a remote directory. Not retried: a session that drops
     * before the list is complete raises, it never shortens the list.
     *
     * @return list<string>
     * @throws RemoteFilesystemException the directory does not exist or cannot be read
     * @throws ConnectionException the session dropped, a signal handler closed the client, or the
     *     server did not report the login directory a relative path needs
     */
    public function getFileList(string $remotePath, bool $includeDotEntries = false): array;

    /**
     * @return array<int|string, int> stat()-format array (numeric 0..12 keys plus dev/ino/mode/... string keys)
     * @throws RemoteFilesystemException
     */
    public function stat(string $remotePath): array;

    /** @throws RemoteFilesystemException */
    public function makeDirectory(string $path, int $mode = 0o755, bool $recursive = false): self;

    /** @throws RemoteFilesystemException */
    public function removeDirectory(string $path): self;

    /**
     * Whether `$path` exists on the remote. Bypasses PHP's stat cache
     * (calls `clearstatcache(true, $uri)` first) so two consecutive
     * checks always see fresh remote state.
     *
     * `false` does not prove that nothing is there. It is also the answer
     * for a link whose target is missing, for a path the server does not
     * let this user look at, for a session that dropped ({@see ping()}
     * returns `false` then too), and for a relative path when the server
     * did not report the login directory.
     *
     * @throws ConnectionException the client has no session: it never connected, it was closed, or
     *     it lost the session in a {@see connect()} or a reconnect that failed
     * @throws InvalidPathException the client refuses to send the path (an empty one, a control
     *     character, a `.` or `..` component, more than 4096 bytes)
     */
    public function fileExists(string $path): bool;

    /**
     * Recursive directory upload. Atomic + retry + progress apply per file
     * (each file is sent the way {@see upload()} sends one). Per-file failures
     * and skips accumulate into the returned {@see UploadResult}.
     *
     * `$localDir` is used as given: the local prefix does not apply to it
     * (see {@see setLocalPrefix()}).
     *
     * @param string $remoteDir Takes the remote prefix the way
     *        {@see upload()}'s remote name does: the directories, the
     *        conflict check and the files all go under
     *        `<prefix>$remoteDir`. An absolute `$remoteDir` (starting
     *        with `/`) bypasses the prefix.
     * @param ConflictPolicy $onConflict What to do when the remote already
     *        has a file at the target path: `Overwrite` (default; the
     *        file is replaced the way {@see upload()} replaces one, see
     *        {@see enableAtomicUploads()}), `Skip` (record in
     *        {@see UploadResult::$skipped}), or `Fail` (raise
     *        {@see RemoteFilesystemException}).
     * @param SymlinkPolicy $symlinks Whether to follow local symlinks.
     *        `Skip` (default) records each symlink in
     *        {@see UploadResult::$skipped}. `Follow` uploads what each link
     *        leads to, under the link's path, so a directory that two paths
     *        lead to is uploaded under both. A directory the upload is
     *        inside already is a cycle: it is left out and recorded in
     *        `skipped` with ` (cycle)` after its path.
     * @param bool $bestEffort When `true`, per-file failures are collected
     *        into {@see UploadResult::$failures} instead of aborting the
     *        whole operation. Default `false` matches the historical
     *        "abort on first failure" behaviour.
     *
     * @throws ConfigurationException invalid remote path, or a local directory that is missing or
     *     cannot be read. With `$bestEffort`, only `$localDir` itself: a subdirectory that
     *     cannot be read is recorded in {@see UploadResult::$failures}.
     * @throws TransferException per-file failure (when `$bestEffort` is false)
     * @throws RemoteFilesystemException mkdir failed, or `Fail`-policy conflict
     * @throws ConnectionException the session dropped and was not restored. With
     *     `$bestEffort`, only while `$remoteDir` itself is checked or created; what is
     *     lost later is recorded in {@see UploadResult::$failures}.
     */
    public function uploadDirectory(
        string $localDir,
        string $remoteDir,
        bool $createRemoteDir = true,
        ?ProgressListenerInterface $progress = null,
        ConflictPolicy $onConflict = ConflictPolicy::Overwrite,
        SymlinkPolicy $symlinks = SymlinkPolicy::Skip,
        bool $bestEffort = false,
    ): UploadResult;

    /**
     * Recursive directory download. Mirrors {@see uploadDirectory()} in
     * reverse; the policy / best-effort knobs behave identically.
     *
     * `SymlinkPolicy::Follow` on the remote side is currently a no-op
     * (ext-ssh2's `url_stat` doesn't reliably expose per-link target
     * resolution across libssh2 versions); remote symlinks are always
     * skipped and logged at `notice` level when `Follow` was requested.
     *
     * A relative `$localDir` gets the local prefix prepended (see
     * {@see setLocalPrefix()}): directories, files and the conflict check
     * all use `<prefix><localDir>`. An absolute one is used as given, and
     * an empty one is refused.
     *
     * The listings and stats between the files are retried like the files
     * themselves, so a session that drops there is revived and the
     * download goes on.
     *
     * @param ConflictPolicy $onConflict What to do when the local
     *        destination already has a file: `Overwrite` (default),
     *        `Skip` (recorded in {@see DownloadResult::$skipped}), or
     *        `Fail` (raise {@see ConfigurationException}).
     * @param SymlinkPolicy $symlinks See note above — remote-side
     *        follow is not implemented.
     * @param bool $bestEffort When `true`, per-file failures accumulate
     *        in {@see DownloadResult::$failures} instead of aborting.
     *
     * @throws ConfigurationException invalid remote path, empty or unwritable local dir, or `Fail`-policy conflict
     * @throws TransferException per-file failure (when `$bestEffort` is false)
     * @throws RemoteFilesystemException remote stat / readdir failed
     * @throws ConnectionException the session dropped and the retry policy did not bring it back
     *     (with `$bestEffort`: only while `$remoteDir` itself was listed)
     */
    public function downloadDirectory(
        string $remoteDir,
        string $localDir,
        ?ProgressListenerInterface $progress = null,
        ConflictPolicy $onConflict = ConflictPolicy::Overwrite,
        SymlinkPolicy $symlinks = SymlinkPolicy::Skip,
        bool $bestEffort = false,
    ): DownloadResult;

    /**
     * Remove a remote directory and everything beneath it. Recurses
     * post-order (children before parent) so a single permission failure
     * on a leaf surfaces with the offending path, rather than after the
     * whole tree has been partially demolished.
     *
     * Never retried: a session that drops ends the call.
     *
     * @throws ConfigurationException invalid remote path, `/` included
     * @throws RemoteFilesystemException unlink or rmdir refused
     * @throws ConnectionException the session dropped while an entry was listed or classified, or a
     *     signal handler closed the client, also when it connected again
     */
    public function removeDirectoryTree(string $remoteDir): self;

    /**
     * Recursively yield every entry under `$remoteDir`, post-order
     * (children before their parent).
     *
     * Each remote read is retried on its own, so a session that drops
     * between two entries is revived and the walk goes on.
     *
     * @param SymlinkPolicy $symlinks Symlink handling. `Skip` (default)
     *        yields each symlink as a {@see EntryType::Symlink} entry
     *        without descending — even if the target is a directory.
     *        `Follow` resolves each symlink via `sftpStat()`: links to
     *        files yield as {@see EntryType::File} (with size), and links
     *        to sockets / FIFOs / devices fall back to
     *        {@see EntryType::Symlink}. A link to a directory is entered:
     *        its contents are listed under the link's path, then the link
     *        as {@see EntryType::Directory}. That includes a link that
     *        leads out of `$remoteDir`, and each of several links to one
     *        directory. Only a link to a directory the walk is inside is a
     *        cycle: it is left out and logged at `debug`. The walk learns
     *        where a link leads from the server (`REALPATH`); one that does
     *        not resolve links there gets each link to a directory as
     *        {@see EntryType::Symlink}, not entered, with a `notice`
     *        record. A linked directory that cannot be listed ends the
     *        walk, as any other does.
     *
     * @return iterable<RemoteEntry>
     * @throws RemoteFilesystemException
     * @throws ConnectionException no session, or (while iterating) the session dropped and the
     *     retry policy did not bring it back
     */
    public function walk(string $remoteDir, SymlinkPolicy $symlinks = SymlinkPolicy::Skip): iterable;
}

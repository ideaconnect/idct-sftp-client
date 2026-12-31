<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Ssh2;

use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;

/**
 * Thin seam over the procedural ext-ssh2 API.
 *
 * Lets the rest of the library call typed methods, and lets unit tests mock
 * every call without loading ext-ssh2. Implementations must NOT add behaviour
 * beyond one-to-one delegation to the underlying ssh2_* function. The three
 * exceptions only translate to ext-ssh2's own values: {@see fingerprintFlags()},
 * {@see setTimeout()} and {@see sftpStreamUri()}.
 *
 * ## A note on session/sftp handle types
 *
 * ext-ssh2 1.4.x — the floor we ship against — still returns PHP `resource`s
 * (`SSH2 Session`, `SSH2 SFTP`) from `ssh2_connect()` and `ssh2_sftp()`. PHP
 * has no `resource` type hint, so handles flow as `mixed` and are documented
 * via `@param resource` / `@return resource|false`. A future ext-ssh2 may
 * return opaque objects instead; both shapes round-trip through `mixed` and
 * `intval()` (the latter yields the resource id under both regimes).
 *
 * @phpstan-type Ssh2Methods array{
 *     kex?: string,
 *     hostkey?: string,
 *     client_to_server?: array{crypt?: string, comp?: string, mac?: string},
 *     server_to_client?: array{crypt?: string, comp?: string, mac?: string}
 * }
 * @phpstan-type Ssh2Callbacks array{
 *     ignore?: callable,
 *     debug?: callable,
 *     macerror?: callable,
 *     disconnect?: callable
 * }
 */
interface Ssh2FunctionsInterface
{
    /**
     * @param Ssh2Methods|null $methods
     * @param Ssh2Callbacks|null $callbacks
     * @return resource|false
     */
    public function connect(string $host, int $port, ?array $methods = null, ?array $callbacks = null): mixed;

    /** Whether the loaded ext-ssh2 has `ssh2_set_timeout()`, new in 1.5.0. {@see setTimeout()} needs it. */
    public function supportsTimeout(): bool;

    /**
     * From now on a request on `$session` that gets no answer fails, like a
     * refused one: after `$seconds` at the earliest, and about a second later
     * at the latest.
     *
     * @param resource $session
     */
    public function setTimeout(mixed $session, int $seconds): void;

    /**
     * The `$flags` argument of `ssh2_fingerprint()` for an algorithm and an
     * encoding, or `null` when the loaded ext-ssh2 cannot compute that
     * algorithm. SHA-256 needs ext-ssh2 1.6.1 or later
     * (`SSH2_FINGERPRINT_SHA256`); older releases have no SHA-256 flag, and
     * the bit the enum's value would set means "raw output" to them.
     */
    public function fingerprintFlags(FingerprintAlgorithm $algorithm, FingerprintEncoding $encoding): ?int;

    /**
     * @param resource $session
     * @param int $flags as returned by {@see fingerprintFlags()}
     */
    public function fingerprint(mixed $session, int $flags): string|false;

    /** @param resource $session */
    public function authNone(mixed $session, string $username): bool;

    /** @param resource $session */
    public function authPassword(mixed $session, string $username, string $password): bool;

    /** @param resource $session */
    public function authPublicKey(
        mixed $session,
        string $username,
        string $publicKey,
        string $privateKey,
        ?string $passphrase = null,
    ): bool;

    /**
     * @param resource $session
     * @return resource|false
     */
    public function sftp(mixed $session): mixed;

    /**
     * @param resource $sftp
     * @return array<int|string, int>|false stat()-format array (numeric 0..12 keys plus dev/ino/mode/... string keys)
     */
    public function sftpStat(mixed $sftp, string $path): array|false;

    /** @param resource $sftp */
    public function sftpMkdir(mixed $sftp, string $path, int $mode, bool $recursive): bool;

    /** @param resource $sftp */
    public function sftpRmdir(mixed $sftp, string $path): bool;

    /** @param resource $sftp */
    public function sftpUnlink(mixed $sftp, string $path): bool;

    /** @param resource $sftp */
    public function sftpRename(mixed $sftp, string $from, string $to): bool;

    /**
     * Ask the server for the canonical absolute form of `$path`
     * (SFTP REALPATH). `'.'` yields the session's login directory.
     *
     * @param resource $sftp
     */
    public function sftpRealpath(mixed $sftp, string $path): string|false;

    /** @param resource $session */
    public function scpRecv(mixed $session, string $remotePath, string $localPath): bool;

    /** @param resource $session */
    public function scpSend(mixed $session, string $localPath, string $remotePath, int $mode): bool;

    /**
     * Execute a remote command and return its stdout stream. Used by
     * the shell-based remote checksum verifier. `$session` is the same
     * resource shape produced by {@see connect()}; typed as `mixed` so
     * callers don't have to plumb a phpstan resource hint through their
     * code (the runtime check is "is it usable by libssh2").
     *
     * @return resource|false
     */
    public function exec(mixed $session, string $command): mixed;

    /** @param resource $session */
    public function disconnect(mixed $session): bool;

    /**
     * Build a stream-wrapper URI for the SFTP filesystem.
     * Lives on the adapter so tests can verify the produced URI by string equality.
     *
     * @param resource $sftp
     */
    public function sftpStreamUri(mixed $sftp, string $path): string;
}

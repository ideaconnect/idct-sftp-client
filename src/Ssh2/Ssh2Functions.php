<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Ssh2;

use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;

/**
 * Default {@see Ssh2FunctionsInterface} implementation backed by ext-ssh2.
 *
 * Every method is a one-line delegation to the corresponding ssh2_* function.
 * Handles flow through as `mixed` because PHP has no `resource` type hint;
 * see the interface docblock for the rationale.
 */
final class Ssh2Functions implements Ssh2FunctionsInterface
{
    // ext-ssh2's `ssh2_fingerprint()` flag bits (php_ssh2.h). Written as
    // literals so the mapping does not depend on which constants the loaded
    // release defines: SHA256 exists only in ext-ssh2 1.6.1 and later.
    private const FINGERPRINT_MD5 = 0x0000;    // SSH2_FINGERPRINT_MD5
    private const FINGERPRINT_SHA1 = 0x0001;   // SSH2_FINGERPRINT_SHA1
    private const FINGERPRINT_RAW = 0x0002;    // SSH2_FINGERPRINT_RAW
    private const FINGERPRINT_SHA256 = 0x0004; // SSH2_FINGERPRINT_SHA256 (ext-ssh2 >= 1.6.1)

    // Every ssh2_* call carries `@` because ext-ssh2 emits E_WARNING on every
    // recoverable false-return (auth rejected, file missing, peer torn down,
    // permission denied). Without suppression those warnings escape to global
    // error handlers (PHPUnit/Behat both convert warnings → exceptions) and
    // prevent our typed exceptions from being thrown. The suppression here is
    // the entire reason the wrapper layer exists; callers see typed
    // exceptions, not raw PHP warnings.

    /** {@inheritDoc} */
    public function connect(string $host, int $port, ?array $methods = null, ?array $callbacks = null): mixed
    {
        return @ssh2_connect($host, $port, $methods ?? [], $callbacks ?? []);
    }

    /** {@inheritDoc} */
    public function supportsTimeout(): bool
    {
        return \function_exists('ssh2_set_timeout');
    }

    /** {@inheritDoc} */
    public function setTimeout(mixed $session, int $seconds): void
    {
        // The guard is for PHPStan too: whether the function is known there
        // depends on the ext-ssh2 it runs with.
        if (\function_exists('ssh2_set_timeout')) {
            // One more: libssh2 compares whole seconds of the clock, so a
            // wait can end up to a second before the limit it was given.
            ssh2_set_timeout($session, $seconds + 1);
        }
    }

    /** {@inheritDoc} */
    public function fingerprintFlags(FingerprintAlgorithm $algorithm, FingerprintEncoding $encoding): ?int
    {
        // ext-ssh2 before 1.6.1 has no SHA-256 flag: there, the bit
        // FingerprintAlgorithm::Sha256's value would set is RAW, and
        // ssh2_fingerprint() silently returns MD5.
        $hash = match ($algorithm) {
            FingerprintAlgorithm::Md5 => self::FINGERPRINT_MD5,
            FingerprintAlgorithm::Sha1 => self::FINGERPRINT_SHA1,
            FingerprintAlgorithm::Sha256 => \defined('SSH2_FINGERPRINT_SHA256') ? self::FINGERPRINT_SHA256 : null,
        };
        if ($hash === null) {
            return null;
        }

        return $encoding === FingerprintEncoding::Raw ? $hash | self::FINGERPRINT_RAW : $hash;
    }

    /** {@inheritDoc} */
    public function fingerprint(mixed $session, int $flags): string|false
    {
        return @ssh2_fingerprint($session, $flags);
    }

    /** {@inheritDoc} */
    public function authNone(mixed $session, string $username): bool
    {
        // ssh2_auth_none returns either true (server allows anonymous)
        // OR an array listing other auth methods the server WOULD accept
        // (i.e. "no, but try these"). We treat anything other than
        // strict true as failure so the caller sees a boolean contract.
        $result = @ssh2_auth_none($session, $username);

        return $result === true;
    }

    /** {@inheritDoc} */
    public function authPassword(mixed $session, string $username, string $password): bool
    {
        return @ssh2_auth_password($session, $username, $password);
    }

    /** {@inheritDoc} */
    public function authPublicKey(
        mixed $session,
        string $username,
        string $publicKey,
        string $privateKey,
        ?string $passphrase = null,
    ): bool {
        // ssh2_auth_pubkey_file's $passphrase param is non-nullable
        // (string), so we coerce null → '' for the "key has no
        // passphrase" case. libssh2 treats empty as "no passphrase".
        return @ssh2_auth_pubkey_file($session, $username, $publicKey, $privateKey, $passphrase ?? '');
    }

    /** {@inheritDoc} */
    public function sftp(mixed $session): mixed
    {
        return @ssh2_sftp($session);
    }

    /**
     * {@inheritDoc}
     *
     * @return array<int|string, int>|false
     */
    public function sftpStat(mixed $sftp, string $path): array|false
    {
        return @ssh2_sftp_stat($sftp, $path);
    }

    /** {@inheritDoc} */
    public function sftpMkdir(mixed $sftp, string $path, int $mode, bool $recursive): bool
    {
        return @ssh2_sftp_mkdir($sftp, $path, $mode, $recursive);
    }

    /** {@inheritDoc} */
    public function sftpRmdir(mixed $sftp, string $path): bool
    {
        return @ssh2_sftp_rmdir($sftp, $path);
    }

    /** {@inheritDoc} */
    public function sftpUnlink(mixed $sftp, string $path): bool
    {
        return @ssh2_sftp_unlink($sftp, $path);
    }

    /** {@inheritDoc} */
    public function sftpRename(mixed $sftp, string $from, string $to): bool
    {
        return @ssh2_sftp_rename($sftp, $from, $to);
    }

    /** {@inheritDoc} */
    public function sftpRealpath(mixed $sftp, string $path): string|false
    {
        return @ssh2_sftp_realpath($sftp, $path);
    }

    /** {@inheritDoc} */
    public function scpRecv(mixed $session, string $remotePath, string $localPath): bool
    {
        return @ssh2_scp_recv($session, $remotePath, $localPath);
    }

    /** {@inheritDoc} */
    public function scpSend(mixed $session, string $localPath, string $remotePath, int $mode): bool
    {
        return @ssh2_scp_send($session, $localPath, $remotePath, $mode);
    }

    /** {@inheritDoc} */
    public function exec(mixed $session, string $command): mixed
    {
        // ssh2_exec's stub types $session as `resource`; we accept mixed at
        // the interface boundary (consistent with the other adapter methods,
        // see AGENTS.md "the one documented boundary over the procedural
        // ext-ssh2 API"). The @ in front silences the recoverable warning
        // libssh2 emits on disconnected sessions.
        // @phpstan-ignore-next-line argument.type
        return @ssh2_exec($session, $command);
    }

    /** {@inheritDoc} */
    public function disconnect(mixed $session): bool
    {
        return @ssh2_disconnect($session);
    }

    /** {@inheritDoc} */
    public function sftpStreamUri(mixed $sftp, string $path): string
    {
        // ext-ssh2 returns a resource (or — in a hypothetical future release — an
        // opaque object). `intval()` yields the resource id in both regimes and
        // is the documented workaround for PHP bug #71376 where `(string)$res`
        // produces "Resource id #N" and breaks the URI.
        return 'ssh2.sftp://' . intval($sftp) . '/' . ltrim($path, '/');
    }
}

<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\HostKey;

/**
 * Hash algorithm to use when computing/comparing the server host-key fingerprint.
 *
 * The integer values are stable identifiers of this library, not ext-ssh2
 * flags: `SftpClient` asks {@see \IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface::fingerprintFlags()}
 * for the `ssh2_fingerprint()` flags. Don't pass `->value` to ext-ssh2
 * yourself: `2` is `SSH2_FINGERPRINT_RAW` there, and SHA-256 is `4`.
 */
enum FingerprintAlgorithm: int
{
    /**
     * MD5 — historical default for `ssh-keygen -l`. Don't pin against
     * MD5 fingerprints in new code; preimage attacks are practical.
     * Included for compatibility with older systems / log archives.
     * A hex pin is 32 digits.
     */
    case Md5 = 0;

    /**
     * SHA-1 — available with every ext-ssh2 release this library supports.
     * Not collision-resistant in general, but for fingerprint comparison
     * against a single specific key blob it's still safe in practice.
     * The known-hosts module ({@see \IDCT\Networking\Ssh\KnownHosts\KnownHostsFile})
     * uses SHA-1 internally for that reason. A hex pin is 40 digits.
     */
    case Sha1 = 1;

    /**
     * SHA-256 — recommended for new pinning. Needs ext-ssh2 1.6.1 or later
     * (the first release with `SSH2_FINGERPRINT_SHA256`). With an older
     * ext-ssh2, `connect()` refuses a SHA-256 pin with a
     * `ConfigurationException` before it opens a session; pin with
     * {@see self::Sha1} there. A hex pin is 64 digits.
     */
    case Sha256 = 2;
}

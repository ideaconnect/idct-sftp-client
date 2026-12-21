<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\HostKey;

/**
 * Encoding the `expectedFingerprint` pin is given in.
 *
 * The integer values are stable identifiers of this library; `SftpClient`
 * gets the `ssh2_fingerprint()` flags from
 * {@see \IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface::fingerprintFlags()}.
 */
enum FingerprintEncoding: int
{
    /**
     * Hex digits of the digest, e.g. `"abcdef0123…"`. Case does not
     * matter, and `:` separators and one leading label of the algorithm
     * (`MD5:`, `SHA1:`, `SHA256:`) are dropped before the comparison.
     * The format `expectedFingerprint` is normally given in.
     */
    case Hex = 0;

    /**
     * Raw binary digest. Same bytes you'd get from `hash($algo, $blob, true)`,
     * compared byte for byte. Useful only when feeding the digest into
     * another binary protocol; for human / config-file use, prefer
     * {@see self::Hex}.
     */
    case Raw = 2;
}

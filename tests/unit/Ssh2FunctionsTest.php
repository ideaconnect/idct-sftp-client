<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;
use IDCT\Networking\Ssh\Ssh2\Ssh2Functions;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;

/**
 * The Ssh2Functions adapter is a one-line delegation shim; every ssh2_* method
 * is exercised end-to-end by the Behat functional suite against a real SFTP
 * server. The pieces with non-trivial pure logic are covered here: URI
 * construction in sftpStreamUri (using a real PHP resource so intval() does
 * the right thing) and the ssh2_fingerprint() flags of fingerprintFlags.
 */
#[CoversClass(Ssh2Functions::class)]
#[UsesClass(FingerprintAlgorithm::class)]
#[UsesClass(FingerprintEncoding::class)]
final class Ssh2FunctionsTest extends TestCase
{
    public function testFingerprintFlagsAreExtSsh2sOwnBits(): void
    {
        // php_ssh2.h: MD5 0x0000, SHA1 0x0001, RAW 0x0002, HEX 0x0000.
        // Literals on purpose: the enum values are not these flags.
        $adapter = new Ssh2Functions();

        self::assertSame(0, $adapter->fingerprintFlags(FingerprintAlgorithm::Md5, FingerprintEncoding::Hex));
        self::assertSame(2, $adapter->fingerprintFlags(FingerprintAlgorithm::Md5, FingerprintEncoding::Raw));
        self::assertSame(1, $adapter->fingerprintFlags(FingerprintAlgorithm::Sha1, FingerprintEncoding::Hex));
        self::assertSame(3, $adapter->fingerprintFlags(FingerprintAlgorithm::Sha1, FingerprintEncoding::Raw));
    }

    public function testSha256FlagsNeedExtSsh2WithSha256(): void
    {
        // SSH2_FINGERPRINT_SHA256 (0x0004) exists from ext-ssh2 1.6.1 on.
        // Without it there is no SHA-256 flag at all, so the adapter says so
        // with null instead of handing out 2 (which is RAW, i.e. raw MD5).
        $adapter = new Ssh2Functions();
        $available = \defined('SSH2_FINGERPRINT_SHA256');

        self::assertSame(
            $available ? 4 : null,
            $adapter->fingerprintFlags(FingerprintAlgorithm::Sha256, FingerprintEncoding::Hex),
        );
        self::assertSame(
            $available ? 6 : null,
            $adapter->fingerprintFlags(FingerprintAlgorithm::Sha256, FingerprintEncoding::Raw),
        );
    }

    public function testSftpStreamUriBuildsExpectedPath(): void
    {
        $adapter = new Ssh2Functions();
        $fakeHandle = fopen('php://memory', 'r+');
        self::assertNotFalse($fakeHandle);

        try {
            $expectedId = (int) $fakeHandle;
            self::assertSame(
                "ssh2.sftp://{$expectedId}/var/upload/file.bin",
                $adapter->sftpStreamUri($fakeHandle, '/var/upload/file.bin'),
            );
        } finally {
            fclose($fakeHandle);
        }
    }

    public function testSftpStreamUriStripsLeadingSlashFromPath(): void
    {
        $adapter = new Ssh2Functions();
        $fakeHandle = fopen('php://memory', 'r+');
        self::assertNotFalse($fakeHandle);

        try {
            $expectedId = (int) $fakeHandle;
            self::assertSame(
                "ssh2.sftp://{$expectedId}/foo/bar",
                $adapter->sftpStreamUri($fakeHandle, '////foo/bar'),
            );
        } finally {
            fclose($fakeHandle);
        }
    }
}

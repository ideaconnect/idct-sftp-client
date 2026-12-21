<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(FingerprintAlgorithm::class)]
final class FingerprintAlgorithmTest extends TestCase
{
    public function testValuesAreStableIdentifiers(): void
    {
        // The values are this library's identifiers (covered surface: from(),
        // tryFrom() and ->value), not ext-ssh2 flags: Ssh2Functions maps them
        // to ssh2_fingerprint()'s bits, where SHA-256 is 4 and 2 means raw.
        self::assertSame(0, FingerprintAlgorithm::Md5->value);
        self::assertSame(1, FingerprintAlgorithm::Sha1->value);
        self::assertSame(2, FingerprintAlgorithm::Sha256->value);
    }
}

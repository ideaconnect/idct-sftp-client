<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;

#[CoversNothing]
final class SftpFixtureTest extends TestCase
{
    public function testAFixtureDestroyedAfterANewerOneLeavesTheWrapperRegistered(): void
    {
        $older = new SftpFixture();
        $olderDir = $older->rootDir;
        $newer = new SftpFixture();
        $newer->writeRemote('/a', 'a');

        unset($older);

        self::assertDirectoryDoesNotExist($olderDir);
        self::assertContains('ssh2.sftp', stream_get_wrappers());
        self::assertSame('a', file_get_contents('ssh2.sftp://1/a'));
    }

    public function testTheActiveFixtureUnregistersTheWrapperWhenDestroyed(): void
    {
        $fixture = new SftpFixture();

        unset($fixture);

        self::assertNotContains('ssh2.sftp', stream_get_wrappers());
    }
}

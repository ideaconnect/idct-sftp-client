<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\EntryType;
use IDCT\Networking\Ssh\Directory\RemoteEntry;
use IDCT\Networking\Ssh\Exception\ConnectionException;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\FakeSftpStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * Relative remote paths resolve against the session's login directory in
 * every method (issue #35). The `ssh2.sftp://` stream wrapper always sends
 * an absolute path, so the client joins a relative one to the directory
 * `sftpRealpath('.')` reports before it builds the stream URI.
 *
 * The fake server below resolves the direct calls (`sftpStat`,
 * `sftpRename`, `sftpUnlink`) the way an SFTP server does: a relative path
 * is taken from `$serverLoginDirectory`. Stream and direct calls of one
 * operation therefore only meet on the same file when the client resolves
 * relative stream paths the same way.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(ExponentialBackoffRetryPolicy::class)]
#[UsesClass(RemoteEntry::class)]
#[UsesClass(DownloadResult::class)]
#[UsesClass(EntryType::class)]
#[UsesClass(\IDCT\Networking\Ssh\Directory\SymlinkPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConnectionException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\TransferException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
final class RelativeRemotePathTest extends TestCase
{
    private SftpFixture $fixture;
    private object $session;
    private object $sftpHandle;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** @var list<string> Every path handed to `sftpStreamUri`, in call order. */
    private array $streamPaths = [];

    /** Where the fake server resolves relative paths of the direct calls. */
    private string $serverLoginDirectory = '/srv/u';

    /** @var list<bool> Answers of the fake server's `sftpStat('/')` liveness probe, one per call; empty means alive. */
    private array $pingAnswers = [];

    protected function setUp(): void
    {
        $this->fixture = new SftpFixture();
        $this->session = new \stdClass();
        $this->sftpHandle = new class {
            public function __toString(): string
            {
                return '1';
            }
        };
        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
    }

    // ─── each stream call site resolves a relative path ─────────────────

    public function testDownloadResolvesARelativePathAgainstTheLoginDirectory(): void
    {
        $this->fixture->writeRemote('/srv/u/x.txt', 'payload');
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/srv/u');
        $local = $this->fixture->rootDir . '/local-x.txt';

        $client->download('x.txt', $local);

        self::assertSame(['/srv/u/x.txt'], $this->streamPaths);
        self::assertSame('payload', file_get_contents($local));
    }

    public function testDownloadStreamResolvesARelativePathAgainstTheLoginDirectory(): void
    {
        $this->fixture->writeRemote('/srv/u/x.txt', 'payload');
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/srv/u');
        $sink = fopen('php://memory', 'w+b');
        self::assertNotFalse($sink);

        try {
            self::assertSame(7, $client->downloadStream('x.txt', $sink));
            rewind($sink);
            self::assertSame('payload', stream_get_contents($sink));
        } finally {
            fclose($sink);
        }

        self::assertSame(['/srv/u/x.txt'], $this->streamPaths);
    }

    public function testResumeDownloadResolvesARelativePathAgainstTheLoginDirectory(): void
    {
        $this->fixture->writeRemote('/srv/u/x.txt', 'payload');
        $client = $this->connectedClient();
        $client->setLocalPrefix($this->fixture->rootDir . '/');
        $this->loginDirectoryIs('/srv/u');

        $client->resumeDownload('x.txt', 'resumed-x.txt');

        self::assertSame(['/srv/u/x.txt'], $this->streamPaths);
        self::assertSame('payload', file_get_contents($this->fixture->rootDir . '/resumed-x.txt'));
    }

    public function testUploadWithoutARemoteNameWritesTheBasenameIntoTheLoginDirectory(): void
    {
        $local = $this->localFile('x.txt', 'payload');
        $client = $this->connectedClient(atomic: false);
        $this->loginDirectoryIs('/srv/u');

        $client->upload($local);

        self::assertSame(['/srv/u/x.txt'], $this->streamPaths);
        self::assertSame('payload', $this->fixture->readRemote('/srv/u/x.txt'));
    }

    public function testAtomicUploadWithoutARemoteNameWritesItsPartialInTheLoginDirectory(): void
    {
        $local = $this->localFile('x.txt', 'payload');
        $client = $this->connectedClient(atomic: true);
        $this->loginDirectoryIs('/srv/u');

        $client->upload($local);

        self::assertCount(1, $this->streamPaths);
        self::assertMatchesRegularExpression('#^/srv/u/\.x\.txt\.partial-[0-9a-f]{8}$#', $this->streamPaths[0]);
        // The rename (a direct call with the relative names) found the
        // partial the stream wrote, so the file sits at its final name.
        self::assertSame('payload', $this->fixture->readRemote('/srv/u/x.txt'));
        self::assertFalse($this->fixture->remoteExists($this->streamPaths[0]));
    }

    public function testUploadStreamResolvesARelativePathAgainstTheLoginDirectory(): void
    {
        $client = $this->connectedClient(atomic: false);
        $this->loginDirectoryIs('/srv/u');
        $source = fopen('php://memory', 'w+b');
        self::assertNotFalse($source);
        fwrite($source, 'payload');
        rewind($source);

        try {
            $client->uploadStream($source, 'x.txt');
        } finally {
            fclose($source);
        }

        self::assertSame(['/srv/u/x.txt'], $this->streamPaths);
        self::assertSame('payload', $this->fixture->readRemote('/srv/u/x.txt'));
    }

    public function testResumeUploadWritesItsResumePartialInTheLoginDirectory(): void
    {
        $local = $this->localFile('x.txt', 'payload');
        $client = $this->connectedClient(atomic: true);
        $this->loginDirectoryIs('/srv/u');

        $client->resumeUpload($local, 'x.txt');

        self::assertSame(['/srv/u/.x.txt.resume'], $this->streamPaths);
        self::assertSame('payload', $this->fixture->readRemote('/srv/u/x.txt'));
        self::assertFalse($this->fixture->remoteExists('/srv/u/.x.txt.resume'));
    }

    public function testGetFileListResolvesARelativePathAgainstTheLoginDirectory(): void
    {
        $this->fixture->writeRemote('/srv/u/dir/a.txt', '');
        $this->fixture->writeRemote('/dir/elsewhere.txt', '');
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/srv/u');

        self::assertSame(['a.txt'], $client->getFileList('dir'));
        self::assertSame(['/srv/u/dir'], $this->streamPaths);
    }

    public function testFileExistsResolvesARelativePathAgainstTheLoginDirectory(): void
    {
        $this->fixture->writeRemote('/srv/u/x.txt', 'payload');
        $this->fixture->writeRemote('/only-at-root.txt', 'payload');
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/srv/u');

        self::assertTrue($client->fileExists('x.txt'));
        self::assertFalse($client->fileExists('only-at-root.txt'));
        self::assertSame(['/srv/u/x.txt', '/srv/u/only-at-root.txt'], $this->streamPaths);
    }

    public function testWalkResolvesItsListAndEntryLookupsButYieldsTheCallersPaths(): void
    {
        $this->fixture->writeRemote('/srv/u/dir/a.txt', 'abc');
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/srv/u');

        $entries = [...$client->walk('dir')];

        // getFileList() opens the directory, entryType() lstat()s the entry.
        self::assertSame(['/srv/u/dir', '/srv/u/dir/a.txt'], $this->streamPaths);
        self::assertCount(1, $entries);
        self::assertSame('dir/a.txt', $entries[0]->path);
        self::assertSame(EntryType::File, $entries[0]->type);
        self::assertSame(3, $entries[0]->size);
    }

    public function testDownloadDirectoryListsWhatItSkippedUnderTheCallersPath(): void
    {
        $this->fixture->writeRemote('/srv/u/dir/a.txt', 'remote');
        $this->fixture->writeRemote('/srv/u/dir/sub/b.txt', 'remote');
        symlink('b.txt', $this->fixture->rootDir . '/srv/u/dir/sub/link');
        $local = \dirname($this->localFile('a.txt', 'kept'));
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/srv/u');

        $result = $client->downloadDirectory('dir', $local, onConflict: ConflictPolicy::Skip);

        self::assertSame(['dir/a.txt', 'dir/sub/link'], $this->sorted($result->skipped));
    }

    // ─── absolute paths and the login directory itself ──────────────────

    public function testAnAbsolutePathIsUsedAsGivenWithoutAskingForTheLoginDirectory(): void
    {
        $this->fixture->writeRemote('/abs/x.txt', 'payload');
        $local = $this->localFile('y.txt', 'other');
        $client = $this->connectedClient(atomic: false);
        $this->ssh2->expects(self::never())->method('sftpRealpath');

        $client->download('/abs/x.txt', $this->fixture->rootDir . '/local-x.txt');
        $client->upload($local, '/abs/y.txt');
        self::assertTrue($client->fileExists('/abs/x.txt'));
        self::assertSame(['x.txt', 'y.txt'], $this->sorted($client->getFileList('/abs')));

        self::assertSame(['/abs/x.txt', '/abs/y.txt', '/abs/x.txt', '/abs'], $this->streamPaths);
    }

    public function testALoginDirectoryOfRootGivesASingleSlash(): void
    {
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/');

        $client->fileExists('x.txt');

        self::assertSame(['/x.txt'], $this->streamPaths);
    }

    public function testATrailingSlashOnTheLoginDirectoryIsNotDoubled(): void
    {
        $client = $this->connectedClient();
        $this->loginDirectoryIs('/srv/u/');

        $client->fileExists('x.txt');

        self::assertSame(['/srv/u/x.txt'], $this->streamPaths);
    }

    public function testTheLoginDirectoryIsAskedForOncePerSession(): void
    {
        $this->fixture->writeRemote('/srv/u/dir/a.txt', '');
        $client = $this->connectedClient();
        $this->ssh2->expects(self::once())
            ->method('sftpRealpath')
            ->with($this->sftpHandle, '.')
            ->willReturn('/srv/u');

        $client->fileExists('dir/a.txt');
        $client->getFileList('dir');

        self::assertSame(['/srv/u/dir/a.txt', '/srv/u/dir'], $this->streamPaths);
    }

    public function testANewSessionAsksForItsOwnLoginDirectory(): void
    {
        $client = $this->connectedClient();
        $this->ssh2->expects(self::exactly(2))
            ->method('sftpRealpath')
            ->with($this->sftpHandle, '.')
            ->willReturnOnConsecutiveCalls('/srv/u', '/srv/v');

        $client->fileExists('x.txt');
        $client->close();
        $client->connect('example.com');
        $client->fileExists('x.txt');

        self::assertSame(['/srv/u/x.txt', '/srv/v/x.txt'], $this->streamPaths);
    }

    public function testTheRetryLoopsReconnectAsksForTheNewSessionsLoginDirectory(): void
    {
        $local = $this->localFile('x.txt', 'payload');
        $client = $this->connectedClient(
            atomic: false,
            policy: new ExponentialBackoffRetryPolicy(maxRetries: 2, baseMs: 1, maxMs: 2, jitter: 0.0),
        );
        $this->ssh2->expects(self::exactly(2))
            ->method('sftpRealpath')
            ->willReturnOnConsecutiveCalls('/srv/u', '/srv/v');
        // The first attempt cannot open its file, and the liveness probe
        // then reports the session dead, so the retry loop reconnects.
        FakeSftpStreamWrapper::$openFailures['ssh2.sftp://1/srv/u/x.txt'] = true;
        $this->pingAnswers = [false];

        $client->upload($local, 'x.txt');

        self::assertSame(['/srv/u/x.txt', '/srv/v/x.txt'], $this->streamPaths);
        self::assertSame('payload', $this->fixture->readRemote('/srv/v/x.txt'));
    }

    // ─── a login directory the server does not report ───────────────────

    public function testAnUnresolvableLoginDirectoryFailsARelativeUpload(): void
    {
        $local = $this->localFile('x.txt', 'payload');
        $client = $this->connectedClient(atomic: false);
        $this->loginDirectoryIs(false);

        try {
            $client->upload($local, 'x.txt');
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('login directory', $e->getMessage());
        }

        self::assertSame([], $this->streamPaths);
    }

    public function testARelativeLoginDirectoryAnswerFailsARelativeDownload(): void
    {
        $client = $this->connectedClient();
        $this->loginDirectoryIs('srv/u');

        $this->expectException(ConnectionException::class);
        $client->download('x.txt', $this->fixture->rootDir . '/local-x.txt');
    }

    public function testFileExistsReportsFalseWhenTheLoginDirectoryIsUnresolvable(): void
    {
        $this->fixture->writeRemote('/x.txt', 'payload');
        $client = $this->connectedClient();
        $this->loginDirectoryIs(false);

        self::assertFalse($client->fileExists('x.txt'));
        self::assertSame([], $this->streamPaths);
    }

    // ─── helpers ────────────────────────────────────────────────────────

    private function loginDirectoryIs(string|false $answer): void
    {
        $this->ssh2->method('sftpRealpath')->with($this->sftpHandle, '.')->willReturn($answer);
    }

    private function connectedClient(bool $atomic = true, ?RetryPolicyInterface $policy = null): SftpClient
    {
        $client = new SftpClient(false, $this->ssh2, $policy ?? new NoRetryPolicy(), $atomic);
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $this->ssh2->method('connect')->willReturn($this->session);
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn($this->sftpHandle);
        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            function (object $h, string $p): string {
                $this->streamPaths[] = $p;

                return 'ssh2.sftp://1/' . ltrim($p, '/');
            },
        );
        $this->ssh2->method('sftpStat')->willReturnCallback(
            function (mixed $h, string $p): array|false {
                if ($p === '/' && $this->pingAnswers !== []) {
                    return array_shift($this->pingAnswers) ? ['size' => 0] : false;
                }
                $real = $this->onServer($p);

                return file_exists($real) ? stat($real) : false;
            },
        );
        $this->ssh2->method('sftpRename')->willReturnCallback(
            fn(mixed $h, string $from, string $to): bool => @rename($this->onServer($from), $this->onServer($to)),
        );
        $this->ssh2->method('sftpUnlink')->willReturnCallback(
            fn(mixed $h, string $p): bool => @unlink($this->onServer($p)),
        );

        $client->connect('example.com');

        return $client;
    }

    /** Fixture file of a direct-call path, resolved the way an SFTP server does. */
    private function onServer(string $path): string
    {
        $absolute = str_starts_with($path, '/') ? $path : $this->serverLoginDirectory . '/' . $path;

        return $this->fixture->rootDir . $absolute;
    }

    private function localFile(string $name, string $contents): string
    {
        $dir = $this->fixture->rootDir . '/local-' . bin2hex(random_bytes(4));
        mkdir($dir, 0o755, true);
        $path = $dir . '/' . $name;
        file_put_contents($path, $contents);

        return $path;
    }

    /**
     * @param list<string> $names
     * @return list<string>
     */
    private function sorted(array $names): array
    {
        sort($names);

        return $names;
    }
}

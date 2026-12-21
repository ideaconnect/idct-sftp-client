<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DirectoryFailure;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\EntryType;
use IDCT\Networking\Ssh\Directory\RemoteEntry;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\InvalidPathException;
use IDCT\Networking\Ssh\Exception\RemoteFilesystemException;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * uploadDirectory() under a remote prefix (issue #36).
 *
 * setRemotePrefix() reaches upload(), uploadStream(), resumeUpload(),
 * scpUpload(), remove() and rename() directly, but uploadDirectory()
 * used to stat and create its directories with the raw path and hand
 * each file to upload(), which adds the prefix on its own — so the
 * directories landed outside the prefix while the files landed inside
 * it, and the onConflict check looked at the wrong path too.
 *
 * The server double below resolves a relative direct-call path
 * (sftpStat, sftpMkdir, sftpRmdir, sftpUnlink, sftpRename) against a
 * login directory that is NOT the fixture root, the way
 * RelativeRemotePathTest's `onServer()` does. DirectoryOperationsTest's
 * double can't be reused here: it maps a relative and an absolute path
 * onto the same place, which would hide a directory created outside
 * the prefix.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConnectionException::class)]
#[UsesClass(RemoteFilesystemException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConfigurationException::class)]
#[UsesClass(InvalidPathException::class)]
#[UsesClass(DirectoryFailure::class)]
#[UsesClass(RemoteEntry::class)]
#[UsesClass(EntryType::class)]
#[UsesClass(UploadResult::class)]
#[UsesClass(DownloadResult::class)]
#[UsesClass(SymlinkPolicy::class)]
#[UsesClass(ConflictPolicy::class)]
final class UploadDirectoryRemotePrefixTest extends TestCase
{
    private SftpFixture $fixture;
    private object $session;
    private object $sftpHandle;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** @var list<string> Every path handed to sftpMkdir, in call order. */
    private array $mkdirPaths = [];

    /**
     * @var list<string> Every path handed to sftpStreamUri, sftpStat,
     *      sftpMkdir, sftpRmdir, sftpUnlink or scpRecv, in call order.
     */
    private array $capturedPaths = [];

    /** Where the fake server resolves relative paths of the direct calls. */
    private string $serverLoginDirectory = '/srv/u';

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
        $this->mkdirPaths = [];
        $this->capturedPaths = [];
    }

    // ─── uploadDirectory() creates its directories under the prefix ───

    public function testAbsolutePrefixCreatesDirectoriesAndFilesUnderIt(): void
    {
        $local = $this->localTree();
        $client = $this->connectedClient();
        $client->setRemotePrefix('/srv/u/pfx/');

        $client->uploadDirectory($local, 'tree');

        self::assertSame(['/srv/u/pfx/tree', '/srv/u/pfx/tree/sub'], $this->mkdirPaths);
        self::assertSame('top', $this->fixture->readRemote('/srv/u/pfx/tree/top.txt'));
        self::assertSame('inner', $this->fixture->readRemote('/srv/u/pfx/tree/sub/inner.txt'));
        self::assertFalse($this->fixture->remoteExists('/srv/u/tree'));
    }

    public function testRelativePrefixCreatesDirectoriesUnderTheLoginDirectory(): void
    {
        $local = $this->localTree();
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $client->uploadDirectory($local, 'tree');

        self::assertSame(['pfx/tree', 'pfx/tree/sub'], $this->mkdirPaths);
        self::assertSame('top', $this->fixture->readRemote('/srv/u/pfx/tree/top.txt'));
        self::assertSame('inner', $this->fixture->readRemote('/srv/u/pfx/tree/sub/inner.txt'));
        self::assertFalse($this->fixture->remoteExists('/srv/u/pfx/pfx'));
        self::assertFalse($this->fixture->remoteExists('/srv/u/tree'));
    }

    public function testAnAbsoluteRemoteDirBypassesThePrefixForDirectoriesToo(): void
    {
        $local = $this->localTree();
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $client->uploadDirectory($local, '/abs/tree');

        self::assertSame(['/abs/tree', '/abs/tree/sub'], $this->mkdirPaths);
        self::assertSame('top', $this->fixture->readRemote('/abs/tree/top.txt'));
        self::assertSame('inner', $this->fixture->readRemote('/abs/tree/sub/inner.txt'));
        self::assertFalse($this->fixture->remoteExists('/srv/u/pfx'));
    }

    public function testARemoteDirOfJustSlashBypassesThePrefix(): void
    {
        $local = $this->localTree();
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $client->uploadDirectory($local, '/');

        self::assertSame('top', $this->fixture->readRemote('/top.txt'));
        self::assertSame('inner', $this->fixture->readRemote('/sub/inner.txt'));
    }

    public function testSkipLeavesThePrefixedFileAloneAndStillUploadsTheOther(): void
    {
        $local = $this->localTree();
        $this->fixture->writeRemote('/srv/u/pfx/tree/top.txt', 'OLD');
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $result = $client->uploadDirectory($local, 'tree', onConflict: ConflictPolicy::Skip);

        self::assertSame([$local . '/top.txt'], $result->skipped);
        self::assertSame('OLD', $this->fixture->readRemote('/srv/u/pfx/tree/top.txt'));
        self::assertSame('inner', $this->fixture->readRemote('/srv/u/pfx/tree/sub/inner.txt'));
    }

    public function testSkipChecksUnderThePrefixNotTheRawPath(): void
    {
        $local = $this->localTree();
        $this->fixture->writeRemote('/srv/u/tree/top.txt', 'OUTSIDE');
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $result = $client->uploadDirectory($local, 'tree', onConflict: ConflictPolicy::Skip);

        self::assertSame([], $result->skipped);
        self::assertSame('top', $this->fixture->readRemote('/srv/u/pfx/tree/top.txt'));
        self::assertSame('OUTSIDE', $this->fixture->readRemote('/srv/u/tree/top.txt'));
    }

    public function testFailReportsThePrefixedPathAndLeavesTheFileUnchanged(): void
    {
        $local = $this->localTree();
        $this->fixture->writeRemote('/srv/u/pfx/tree/top.txt', 'OLD');
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        try {
            $client->uploadDirectory($local, 'tree', onConflict: ConflictPolicy::Fail);
            self::fail('expected RemoteFilesystemException');
        } catch (RemoteFilesystemException $e) {
            self::assertStringContainsString('existing remote file pfx/tree/top.txt', $e->getMessage());
        }
        self::assertSame('OLD', $this->fixture->readRemote('/srv/u/pfx/tree/top.txt'));
    }

    public function testTheSameUploadDirectoryTwiceUnderThePrefixSucceedsTheSecondTime(): void
    {
        $local = $this->localTree();
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $client->uploadDirectory($local, 'tree');
        $result = $client->uploadDirectory($local, 'tree');

        self::assertSame(2, $result->filesTransferred);
    }

    public function testCreateRemoteDirFalseStillCreatesMissingSubdirectoriesUnderThePrefix(): void
    {
        $local = $this->localTree();
        mkdir($this->fixture->rootDir . '/srv/u/pfx/tree', 0o755, true);
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $client->uploadDirectory($local, 'tree', createRemoteDir: false);

        self::assertSame(['pfx/tree/sub'], $this->mkdirPaths);
    }

    public function testSftpMkdirFailureNamesThePrefixedSubdirectory(): void
    {
        $local = $this->localTree();
        $client = $this->connectedClient(sftpMkdir: fn(): false => false);
        $client->setRemotePrefix('pfx/');

        $this->expectException(RemoteFilesystemException::class);
        $this->expectExceptionMessage('unable to create remote directory pfx/tree/sub');
        $client->uploadDirectory($local, 'tree');
    }

    // ─── a rejected local entry name is its own failure, not an abort
    //     of the whole call (PR #48 review, finding 1) ─────────────────

    public function testBestEffortRecordsAFailureForOneRejectedFileInsteadOfAbortingTheWholeCall(): void
    {
        $local = $this->localTree();
        file_put_contents($local . "/bad\nname.txt", 'nope');
        $client = $this->connectedClient();

        $result = $client->uploadDirectory($local, 'tree', bestEffort: true);

        self::assertSame(2, $result->filesTransferred);
        self::assertCount(1, $result->failures);
        self::assertSame($local . "/bad\nname.txt", $result->failures[0]->path);
        self::assertSame(InvalidPathException::class, $result->failures[0]->exceptionClass);
    }

    public function testDefaultPoliciesSkipARejectedSymlinkNameWithoutThrowing(): void
    {
        $local = $this->localTree();
        symlink($local . '/top.txt', $local . "/lnk\r");
        $client = $this->connectedClient();

        $result = $client->uploadDirectory($local, 'tree');

        self::assertContains($local . "/lnk\r", $result->skipped);
        self::assertSame([], $result->failures);
    }

    public function testBestEffortRecordsAFailureForOneRejectedSubdirectoryNameInsteadOfItsFiles(): void
    {
        $local = $this->localTree();
        mkdir($local . "/bad\x01dir", 0o755, true);
        file_put_contents($local . "/bad\x01dir/inner.txt", 'inner');
        $client = $this->connectedClient();

        $result = $client->uploadDirectory($local, 'tree', bestEffort: true);

        self::assertSame(2, $result->filesTransferred);
        self::assertCount(1, $result->failures);
        self::assertSame($local . "/bad\x01dir", $result->failures[0]->path);
        self::assertSame(InvalidPathException::class, $result->failures[0]->exceptionClass);
        foreach ($this->mkdirPaths as $p) {
            self::assertStringNotContainsString("bad\x01dir", $p);
        }
    }

    public function testDefaultPoliciesThrowForARejectedEmptySubdirectoryNameWithoutCreatingIt(): void
    {
        $local = $this->localTree();
        mkdir($local . "/bad\x01empty", 0o755, true);
        $client = $this->connectedClient();

        try {
            $client->uploadDirectory($local, 'tree');
            self::fail('expected InvalidPathException');
        } catch (InvalidPathException) {
            // expected — a name the path rules reject throws before
            // its sftpMkdir(), even for an otherwise-empty directory
            // that used to be created and leave nothing to fail.
        }

        foreach ($this->mkdirPaths as $p) {
            self::assertStringNotContainsString("bad\x01", $p);
        }
    }

    // ─── uploadStream() and resumeUpload() also apply the prefix ──────

    public function testUploadStreamWritesUnderThePrefix(): void
    {
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');
        $source = fopen('php://memory', 'w+b');
        self::assertNotFalse($source);
        fwrite($source, 'payload');
        rewind($source);

        try {
            $client->uploadStream($source, 'x.txt');
        } finally {
            fclose($source);
        }

        self::assertSame('payload', $this->fixture->readRemote('/srv/u/pfx/x.txt'));
    }

    public function testResumeUploadWritesUnderThePrefix(): void
    {
        $local = $this->fixture->rootDir . '/resume-src.txt';
        file_put_contents($local, 'payload');
        $client = $this->connectedClient();
        $client->setRemotePrefix('pfx/');

        $client->resumeUpload($local, 'x.txt');

        self::assertSame('payload', $this->fixture->readRemote('/srv/u/pfx/x.txt'));
    }

    // ─── every other method takes its remote path as given ────────────

    /** @return iterable<string, array{0: string}> */
    public static function methodsThatIgnoreTheRemotePrefix(): iterable
    {
        yield 'download' => ['download'];
        yield 'downloadStream' => ['downloadStream'];
        yield 'resumeDownload' => ['resumeDownload'];
        yield 'scpDownload' => ['scpDownload'];
        yield 'getFileList' => ['getFileList'];
        yield 'stat' => ['stat'];
        yield 'makeDirectory' => ['makeDirectory'];
        yield 'removeDirectory' => ['removeDirectory'];
        yield 'fileExists' => ['fileExists'];
        yield 'walk' => ['walk'];
        yield 'downloadDirectory' => ['downloadDirectory'];
        yield 'removeDirectoryTree' => ['removeDirectoryTree'];
    }

    /**
     * Today you can make any one of these methods apply the remote
     * prefix and all the other unit tests stay green — nothing pins
     * the docblock's "every other method takes its remote path as
     * given" sentence. This closes that gap: every captured path a
     * row's method hands to the adapter must come out without the
     * prefix, whichever shape (raw, or resolved against the login
     * directory) it takes otherwise.
     */
    #[DataProvider('methodsThatIgnoreTheRemotePrefix')]
    public function testTwelveOtherMethodsTakeTheirRemotePathAsGiven(string $method): void
    {
        $this->fixture->writeRemote('/srv/u/rel/x.txt', 'payload');
        mkdir($this->fixture->rootDir . '/srv/u/rel/emptydir', 0o755, true);
        $this->fixture->writeRemote('/srv/u/rel/tree-to-remove/inner.txt', 'x');
        $client = $this->connectedClient();
        $client->setRemotePrefix('/pfx/');

        match ($method) {
            'download' => $client->download('rel/x.txt', $this->fixture->rootDir . '/dl.txt'),
            'downloadStream' => $this->downloadToMemory($client, 'rel/x.txt'),
            'resumeDownload' => $client->resumeDownload('rel/x.txt', $this->fixture->rootDir . '/dl-resume.txt'),
            'scpDownload' => $client->scpDownload('rel/x.txt', $this->fixture->rootDir . '/dl-scp.txt'),
            'getFileList' => $client->getFileList('rel'),
            'stat' => $client->stat('rel/x.txt'),
            'makeDirectory' => $client->makeDirectory('rel/newdir'),
            'removeDirectory' => $client->removeDirectory('rel/emptydir'),
            'fileExists' => $client->fileExists('rel/x.txt'),
            'walk' => iterator_to_array($client->walk('rel'), false),
            'downloadDirectory' => $client->downloadDirectory('rel', $this->fixture->rootDir . '/dl-dir'),
            'removeDirectoryTree' => $client->removeDirectoryTree('rel/tree-to-remove'),
        };

        self::assertNotEmpty($this->capturedPaths, $method . '() never reached the adapter');
        foreach ($this->capturedPaths as $p) {
            self::assertFalse(
                str_starts_with($p, '/pfx/') || str_starts_with($p, 'pfx/'),
                $method . "() applied the remote prefix to '" . $p . "'",
            );
        }
    }

    private function downloadToMemory(SftpClient $client, string $remotePath): void
    {
        $sink = fopen('php://memory', 'w+b');
        self::assertNotFalse($sink);

        try {
            $client->downloadStream($remotePath, $sink);
        } finally {
            fclose($sink);
        }
    }

    // ─── helpers ────────────────────────────────────────────────────

    /** Local tree: top.txt ("top") and sub/inner.txt ("inner"). */
    private function localTree(): string
    {
        $root = $this->fixture->rootDir . '/local-' . bin2hex(random_bytes(4));
        mkdir($root . '/sub', 0o755, true);
        file_put_contents($root . '/top.txt', 'top');
        file_put_contents($root . '/sub/inner.txt', 'inner');

        return $root;
    }

    /** @param (callable(mixed, string, int, bool): bool)|null $sftpMkdir */
    private function connectedClient(?callable $sftpMkdir = null): SftpClient
    {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy(), atomicUploads: false);
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $this->ssh2->method('connect')->willReturn($this->session);
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn($this->sftpHandle);
        $this->ssh2->method('sftpRealpath')->with($this->sftpHandle, '.')->willReturn($this->serverLoginDirectory);

        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            function (object $h, string $p): string {
                $this->capturedPaths[] = $p;

                return 'ssh2.sftp://1' . $p;
            },
        );
        $this->ssh2->method('sftpStat')->willReturnCallback(
            function (mixed $h, string $p): array|false {
                $this->capturedPaths[] = $p;
                $real = $this->onServer($p);

                return file_exists($real) ? stat($real) : false;
            },
        );
        $this->ssh2->method('sftpMkdir')->willReturnCallback(
            $sftpMkdir === null
                ? function (mixed $h, string $p, int $mode, bool $recursive): bool {
                    $this->capturedPaths[] = $p;
                    $this->mkdirPaths[] = $p;
                    $real = $this->onServer($p);
                    if (! $recursive && is_dir($real)) {
                        // Mirrors a real SFTP server: a non-recursive mkdir
                        // refuses a path that already exists. A recursive
                        // one ("mkdir -p") tolerates the final dir existing.
                        return false;
                    }

                    return @mkdir($real, $mode, $recursive) || ($recursive && is_dir($real));
                }
            : function (mixed $h, string $p, int $mode, bool $recursive) use ($sftpMkdir): bool {
                $this->capturedPaths[] = $p;
                $this->mkdirPaths[] = $p;

                return $sftpMkdir($h, $p, $mode, $recursive);
            },
        );
        $this->ssh2->method('sftpRmdir')->willReturnCallback(
            function (mixed $h, string $p): bool {
                $this->capturedPaths[] = $p;

                return @rmdir($this->onServer($p));
            },
        );
        $this->ssh2->method('sftpUnlink')->willReturnCallback(
            function (mixed $h, string $p): bool {
                $this->capturedPaths[] = $p;

                return @unlink($this->onServer($p));
            },
        );
        $this->ssh2->method('sftpRename')->willReturnCallback(
            fn(mixed $h, string $from, string $to): bool => @rename($this->onServer($from), $this->onServer($to)),
        );
        $this->ssh2->method('scpRecv')->willReturnCallback(
            function (mixed $s, string $remotePath, string $localPath): bool {
                $this->capturedPaths[] = $remotePath;

                return (bool) @copy($this->onServer($remotePath), $localPath);
            },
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
}

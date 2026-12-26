<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\EntryType;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * The local prefix (`setLocalPrefix()`): it applies to the local
 * destination of the download calls (`download()`, `resumeDownload()`,
 * `scpDownload()`, `downloadDirectory()`) and never to an upload's local
 * source. An absolute local path bypasses it; a relative one gets it
 * prepended verbatim.
 *
 * Layout: the SftpFixture's temp dir backs the remote side (`/remote/...`);
 * the local side lives in `<root>/L`, with the prefix `<root>/L/pfx/` and a
 * directory `<root>/L/abs` for absolute names. Tests that pass relative
 * local paths run with `<root>/L` as the working directory, so a path that
 * misses the prefix lands where the assertions can see it.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(ConfigurationException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConnectionException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\InvalidPathException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\RemoteFilesystemException::class)]
#[UsesClass(TransferException::class)]
#[UsesClass(ConflictPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Directory\SymlinkPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Directory\DirectoryFailure::class)]
#[UsesClass(\IDCT\Networking\Ssh\Directory\RemoteEntry::class)]
#[UsesClass(EntryType::class)]
#[UsesClass(UploadResult::class)]
#[UsesClass(DownloadResult::class)]
final class LocalPrefixTest extends TestCase
{
    private SftpFixture $fixture;
    private object $session;
    private object $sftpHandle;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** `<root>/L`: the local side of every test. */
    private string $local;

    /** `<root>/L/pfx/`: the absolute local prefix. */
    private string $prefix;

    private string $previousCwd;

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

        $this->local = $this->fixture->rootDir . '/L';
        $this->prefix = $this->local . '/pfx/';
        mkdir($this->local . '/pfx', 0o755, true);
        mkdir($this->local . '/abs', 0o755, true);
        mkdir($this->fixture->rootDir . '/remote', 0o755, true);

        $this->previousCwd = (string) getcwd();
    }

    protected function tearDown(): void
    {
        chdir($this->previousCwd);
    }

    // ─── download(), resumeDownload(), scpDownload() ──────────────────

    public function testDownloadWithAnAbsoluteNameWritesThereAndNothingUnderThePrefix(): void
    {
        $this->fixture->writeRemote('/remote/f.txt', 'remote-bytes');
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        $client->download('/remote/f.txt', $this->local . '/abs/out.txt');

        self::assertSame('remote-bytes', file_get_contents($this->local . '/abs/out.txt'));
        self::assertSame([], $this->entriesUnder($this->local . '/pfx'));
    }

    public function testDownloadPrependsThePrefixToARelativeNameAndToTheBasenameDefault(): void
    {
        $this->fixture->writeRemote('/remote/f.txt', 'remote-bytes');
        chdir($this->local);
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        $client->download('/remote/f.txt', 'out.txt');
        $client->download('/remote/f.txt');

        self::assertSame('remote-bytes', file_get_contents($this->prefix . 'out.txt'));
        self::assertSame('remote-bytes', file_get_contents($this->prefix . 'f.txt'));
        self::assertSame(['abs', 'pfx', 'pfx/f.txt', 'pfx/out.txt'], $this->entriesUnder($this->local));
    }

    public function testDownloadPrependsThePrefixVerbatimWithoutAddingASeparator(): void
    {
        $this->fixture->writeRemote('/remote/f.txt', 'remote-bytes');
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->local . '/local-');

        $client->download('/remote/f.txt', 'x.bin');

        self::assertSame('remote-bytes', file_get_contents($this->local . '/local-x.bin'));
    }

    public function testResumeDownloadWithAnAbsoluteNameAppendsToTheFileThere(): void
    {
        $this->fixture->writeRemote('/remote/f.txt', 'abcdefghij');
        $partial = $this->local . '/abs/part.txt';
        file_put_contents($partial, 'abcd');
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        // No offset: it is read from the partial at the absolute path.
        $client->resumeDownload('/remote/f.txt', $partial);

        self::assertSame('abcdefghij', file_get_contents($partial));
        self::assertSame([], $this->entriesUnder($this->local . '/pfx'));
    }

    public function testScpDownloadWithAnAbsoluteNameHandsItToScpRecvAsGiven(): void
    {
        $this->fixture->writeRemote('/remote/f.txt', 'remote-bytes');
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);
        $this->ssh2->expects(self::once())->method('scpRecv')
            ->with($this->session, '/remote/f.txt', $this->local . '/abs/out.txt')
            ->willReturn(true);

        $client->scpDownload('/remote/f.txt', $this->local . '/abs/out.txt');
    }

    public function testScpDownloadPrependsThePrefixToARelativeName(): void
    {
        $this->fixture->writeRemote('/remote/f.txt', 'remote-bytes');
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);
        $this->ssh2->expects(self::once())->method('scpRecv')
            ->with($this->session, '/remote/f.txt', $this->prefix . 'out.txt')
            ->willReturn(true);

        $client->scpDownload('/remote/f.txt', 'out.txt');
    }

    // ─── uploads: the local source never takes the prefix ─────────────

    public function testUploadReadsARelativeLocalPathAsGiven(): void
    {
        $this->writeUploadSources();
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        try {
            $client->upload('only-in-prefix.txt', '/remote/up.txt');
            self::fail('upload() read a file that exists only under the local prefix');
        } catch (TransferException $e) {
            self::assertStringContainsString('Local file does not exist', $e->getMessage());
        }
        $client->upload('cwd-only.txt', '/remote/up.txt');

        self::assertSame('from-cwd', $this->fixture->readRemote('/remote/up.txt'));
    }

    public function testResumeUploadReadsARelativeLocalPathAsGiven(): void
    {
        $this->writeUploadSources();
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        try {
            $client->resumeUpload('only-in-prefix.txt', '/remote/up.txt');
            self::fail('resumeUpload() read a file that exists only under the local prefix');
        } catch (TransferException $e) {
            self::assertStringContainsString('Local file does not exist', $e->getMessage());
        }
        $client->resumeUpload('cwd-only.txt', '/remote/up.txt');

        self::assertSame('from-cwd', $this->fixture->readRemote('/remote/up.txt'));
    }

    public function testScpUploadReadsARelativeLocalPathAsGiven(): void
    {
        $this->writeUploadSources();
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);
        $this->ssh2->expects(self::once())->method('scpSend')
            ->with($this->session, 'cwd-only.txt', '/remote/up.txt', 0o644)
            ->willReturn(true);

        try {
            $client->scpUpload('only-in-prefix.txt', '/remote/up.txt');
            self::fail('scpUpload() read a file that exists only under the local prefix');
        } catch (TransferException $e) {
            self::assertStringContainsString('Local file does not exist', $e->getMessage());
        }
        $client->scpUpload('cwd-only.txt', '/remote/up.txt');
    }

    public function testUploadDirectoryReadsARelativeLocalDirAsGiven(): void
    {
        $this->writeUploadSources();
        mkdir($this->local . '/srcdir');
        file_put_contents($this->local . '/srcdir/a.txt', 'from-cwd');
        mkdir($this->prefix . 'srcdir');
        file_put_contents($this->prefix . 'srcdir/b.txt', 'from-prefix');
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        $result = $client->uploadDirectory('srcdir', '/remote/tree');

        self::assertSame(1, $result->filesTransferred);
        self::assertSame('from-cwd', $this->fixture->readRemote('/remote/tree/a.txt'));
        self::assertFalse($this->fixture->remoteExists('/remote/tree/b.txt'));
    }

    // ─── downloadDirectory() ──────────────────────────────────────────

    public function testDownloadDirectoryPutsARelativeLocalDirUnderAnAbsolutePrefix(): void
    {
        $this->writeRemoteTree();
        chdir($this->local);
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        $result = $client->downloadDirectory('/remote/tree', 'tree');

        self::assertSame(2, $result->filesTransferred);
        // The sizes of the files under the prefix, where they landed.
        self::assertSame(5, $result->bytesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame('aaa', file_get_contents($this->prefix . 'tree/a.txt'));
        self::assertSame('bb', file_get_contents($this->prefix . 'tree/sub/b.txt'));
        self::assertSame(
            ['abs', 'pfx', 'pfx/tree', 'pfx/tree/a.txt', 'pfx/tree/sub', 'pfx/tree/sub/b.txt', 'pfx/tree/sub/empty'],
            $this->entriesUnder($this->local),
        );
    }

    public function testDownloadDirectoryPutsARelativeLocalDirUnderARelativePrefix(): void
    {
        $this->writeRemoteTree();
        chdir($this->local);
        $client = $this->newConnectedClient();
        $client->setLocalPrefix('pfx/');

        $result = $client->downloadDirectory('/remote/tree', 'tree');

        self::assertSame(2, $result->filesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame('aaa', file_get_contents($this->prefix . 'tree/a.txt'));
        self::assertSame('bb', file_get_contents($this->prefix . 'tree/sub/b.txt'));
        self::assertSame(
            ['abs', 'pfx', 'pfx/tree', 'pfx/tree/a.txt', 'pfx/tree/sub', 'pfx/tree/sub/b.txt', 'pfx/tree/sub/empty'],
            $this->entriesUnder($this->local),
        );
    }

    public function testDownloadDirectoryWithAnAbsoluteLocalDirWritesThereAndNothingUnderThePrefix(): void
    {
        $this->writeRemoteTree();
        chdir($this->local);
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        $result = $client->downloadDirectory('/remote/tree', $this->local . '/abs/tree');

        self::assertSame(2, $result->filesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame(
            ['abs', 'abs/tree', 'abs/tree/a.txt', 'abs/tree/sub', 'abs/tree/sub/b.txt', 'abs/tree/sub/empty', 'pfx'],
            $this->entriesUnder($this->local),
        );
    }

    public function testDownloadDirectorySkipKeepsAnExistingFileUnderThePrefix(): void
    {
        $this->writeRemoteTree();
        mkdir($this->prefix . 'tree');
        file_put_contents($this->prefix . 'tree/a.txt', 'KEEP');
        chdir($this->local);
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        $result = $client->downloadDirectory('/remote/tree', 'tree', onConflict: ConflictPolicy::Skip);

        self::assertSame('KEEP', file_get_contents($this->prefix . 'tree/a.txt'));
        self::assertSame(['/remote/tree/a.txt'], $result->skipped);
        self::assertSame(1, $result->filesTransferred);
        self::assertSame('bb', file_get_contents($this->prefix . 'tree/sub/b.txt'));
    }

    public function testDownloadDirectoryFailRefusesAnExistingFileUnderThePrefix(): void
    {
        $this->writeRemoteTree();
        mkdir($this->prefix . 'tree');
        file_put_contents($this->prefix . 'tree/a.txt', 'KEEP');
        chdir($this->local);
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        try {
            $client->downloadDirectory('/remote/tree', 'tree', onConflict: ConflictPolicy::Fail);
            self::fail('ConflictPolicy::Fail overwrote an existing file under the local prefix');
        } catch (ConfigurationException $e) {
            self::assertStringContainsString(
                'refusing to overwrite existing local file ' . $this->prefix . 'tree/a.txt',
                $e->getMessage(),
            );
        }
        self::assertSame('KEEP', file_get_contents($this->prefix . 'tree/a.txt'));
    }

    public function testDownloadDirectoryRefusesAnEmptyLocalDir(): void
    {
        // An empty remote tree: whatever happens, nothing gets written.
        mkdir($this->fixture->rootDir . '/remote/empty');
        chdir($this->local);
        $client = $this->newConnectedClient();
        $client->setLocalPrefix($this->prefix);

        try {
            $client->downloadDirectory('/remote/empty', '');
            self::fail('downloadDirectory() accepted an empty local directory');
        } catch (ConfigurationException $e) {
            self::assertStringContainsString('local directory must not be empty', $e->getMessage());
        }
        self::assertSame(['abs', 'pfx'], $this->entriesUnder($this->local));
    }

    // ─── helpers ───────────────────────────────────────────────────────

    /**
     * `<root>/L/cwd-only.txt` and `<root>/L/pfx/only-in-prefix.txt`, with
     * `<root>/L` as the working directory.
     */
    private function writeUploadSources(): void
    {
        file_put_contents($this->local . '/cwd-only.txt', 'from-cwd');
        file_put_contents($this->prefix . 'only-in-prefix.txt', 'from-prefix');
        chdir($this->local);
    }

    /** `/remote/tree/a.txt`, `/remote/tree/sub/b.txt` and the empty `/remote/tree/sub/empty`. */
    private function writeRemoteTree(): void
    {
        $this->fixture->writeRemote('/remote/tree/a.txt', 'aaa');
        $this->fixture->writeRemote('/remote/tree/sub/b.txt', 'bb');
        mkdir($this->fixture->rootDir . '/remote/tree/sub/empty');
    }

    /**
     * Every file and directory under `$dir`, relative to it, sorted.
     *
     * @return list<string>
     */
    private function entriesUnder(string $dir): array
    {
        $entries = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST,
        );
        foreach ($iterator as $path => $info) {
            $entries[] = substr((string) $path, \strlen($dir) + 1);
        }
        sort($entries);

        return $entries;
    }

    /**
     * A connected client whose SFTP primitives work on the fixture's temp
     * dir (remote paths are absolute, so no login directory is needed).
     */
    private function newConnectedClient(): SftpClient
    {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy(), false);
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $this->ssh2->method('connect')->willReturn($this->session);
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn($this->sftpHandle);
        $this->ssh2->method('sftpRealpath')->willReturn('/'); // the session is alive
        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            static fn(object $h, string $p): string => 'ssh2.sftp://1/' . ltrim($p, '/'),
        );

        $abs = fn(string $p): string => $this->fixture->rootDir . '/' . ltrim($p, '/');

        $this->ssh2->method('sftpStat')->willReturnCallback(
            static function (mixed $h, string $p) use ($abs): array|false {
                $real = $abs($p);

                return file_exists($real) ? stat($real) : false;
            },
        );
        $this->ssh2->method('sftpMkdir')->willReturnCallback(
            static fn(mixed $h, string $p, int $mode, bool $recursive): bool
                => @mkdir($abs($p), $mode, $recursive) || is_dir($abs($p)),
        );
        $this->ssh2->method('sftpRename')->willReturnCallback(
            static fn(mixed $h, string $from, string $to): bool => rename($abs($from), $abs($to)),
        );

        $client->connect('example.com');

        return $client;
    }
}

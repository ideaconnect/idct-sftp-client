<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Auth\CredentialsInterface;
use IDCT\Networking\Ssh\Auth\CredentialsLoaderInterface;
use IDCT\Networking\Ssh\Checksum\RedownloadRemoteHasher;
use IDCT\Networking\Ssh\Checksum\RemoteHasherInterface;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DirectoryFailure;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\EntryType;
use IDCT\Networking\Ssh\Directory\RemoteEntry;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\AuthenticationException;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\ConnectionException;
use IDCT\Networking\Ssh\Exception\HostKeyVerificationException;
use IDCT\Networking\Ssh\Exception\RemoteFilesystemException;
use IDCT\Networking\Ssh\Exception\SshException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\KnownHosts\HostKeyVerification;
use IDCT\Networking\Ssh\KnownHosts\HostKeyVerifier;
use IDCT\Networking\Ssh\KnownHosts\KnownHostsFile;
use IDCT\Networking\Ssh\KnownHosts\UnknownHostPolicy;
use IDCT\Networking\Ssh\Progress\ProgressListenerInterface;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\CapturingLogger;
use IDCT\Networking\Ssh\Tests\Support\FakeSftpStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\RecordingProgressListener;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * An SSH session that dies between two remote calls (#55, #56).
 *
 * ext-ssh2 returns the same `false` for "the server says no" and "there is
 * no server any more". A directory operation that takes the second for the
 * first leaves files out and returns normally, or overwrites files it was
 * told to keep, so these tests end the session at one chosen call and check
 * that the tree still arrives whole, or that the call says what is missing.
 *
 * Every session of the fake server has an SFTP handle with an id of its
 * own, which is also the host of its stream URIs. {@see dropSession()}
 * makes every later call with the current id fail, the direct ones and the
 * stream ones; a reconnect gets the next id and works. Directories list in
 * sorted order, so `/tree/a.txt` is always the first entry of
 * {@see plantTree()}.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[CoversClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(RedownloadRemoteHasher::class)]
#[UsesClass(ExponentialBackoffRetryPolicy::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(DirectoryFailure::class)]
#[UsesClass(DownloadResult::class)]
#[UsesClass(EntryType::class)]
#[UsesClass(RemoteEntry::class)]
#[UsesClass(SymlinkPolicy::class)]
#[UsesClass(UploadResult::class)]
#[UsesClass(AuthenticationException::class)]
#[UsesClass(ConfigurationException::class)]
#[UsesClass(ConnectionException::class)]
#[UsesClass(HostKeyVerificationException::class)]
#[UsesClass(RemoteFilesystemException::class)]
#[UsesClass(SshException::class)]
#[UsesClass(TransferException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
#[UsesClass(HostKeyVerification::class)]
#[UsesClass(HostKeyVerifier::class)]
#[UsesClass(KnownHostsFile::class)]
final class DeadSessionTest extends TestCase
{
    /** Remote path below /tree => contents; every file has a size of its own. */
    private const FILES = [
        'a.txt' => 'a',
        'b.txt' => 'bb',
        'nested/d.txt' => 'dddd',
        'nested/deep/e.txt' => 'eeeee',
        'z.txt' => 'zzzzzzz',
    ];

    private const BYTES = 1 + 2 + 4 + 5 + 7;

    /**
     * Each transfer that takes a listener => event => what the file it
     * writes holds when {@see transferWhole()} stops there, with chunks of
     * 2 bytes. An empty list: there is no such file.
     */
    private const STOPPED_AT = [
        'upload()' => ['started' => [], 'progress' => ['pa']],
        'uploadStream()' => ['started' => [], 'progress' => ['pa']],
        'resumeUpload()' => ['started' => ['pay'], 'progress' => ['paylo']],
        'download()' => ['started' => [], 'progress' => ['pa']],
        'downloadStream()' => ['started' => [''], 'progress' => ['pa']],
        'resumeDownload()' => ['started' => ['pay'], 'progress' => ['paylo']],
    ];

    private SftpFixture $fixture;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** SFTP sessions opened so far; also the id of the current handle. */
    private int $sessions = 0;

    /** Connects the client asked for, the refused ones too. */
    private int $connects = 0;

    /** @var array<int, int> id of each session the client disconnected => how many files and directories were open then */
    private array $ended = [];

    /** @var array<int, object> every session the client opened and did not disconnect, one without an id too */
    private array $transports = [];

    /** @var array{string, \Closure}|null what {@see atMoment()} set and {@see moment()} has not run yet */
    private ?array $signal = null;

    private ?\Throwable $disconnectThrows = null;

    private bool $serverIsGone = false;

    /** How many of the next connects are refused before the server is back. */
    private int $refusals = 0;

    /** Connects are refused until then, on the clock of hrtime(). */
    private int $backAt = 0;

    /** How many of the next sessions get no SFTP subsystem. */
    private int $subsystemFailures = 0;

    private bool $serverRejectsLogins = false;

    /** @var list<string> `user@host:port` of every password login */
    private array $logins = [];

    private bool $serverDeniesRootStat = false;

    /** @var array<string, true> remote paths a live server cannot stat */
    private array $unstatable = [];

    private bool $serverRefusesDeletes = false;

    private ?\Throwable $deleteThrows = null;

    /** @var list<array{string, string}> every rename the client asked for */
    private array $renames = [];

    private CapturingLogger $logger;

    protected function setUp(): void
    {
        $this->fixture = new SftpFixture();
        $this->logger = new CapturingLogger();
        $this->logger->afterRecord = $this->moment(...);
        // A server does not create the parents of a file it is asked to write.
        FakeSftpStreamWrapper::$createsParents = false;
        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $this->ssh2->method('connect')->willReturnCallback(function (string $host, int $port): object|false {
            ++$this->connects;
            if ($this->refusals > 0) {
                --$this->refusals;
                $this->moment('connect() is refused');

                return false;
            }
            if ($this->serverIsGone || hrtime(true) < $this->backAt) {
                return false;
            }
            $session = (object) ['address' => $host . ':' . $port];
            $this->transports[spl_object_id($session)] = $session;
            $this->moment('connect() is done');

            return $session;
        });
        $this->ssh2->method('authPassword')->willReturnCallback(function (object $session, string $user): bool {
            $this->logins[] = $user . '@' . $session->address;
            $this->moment('the login is done');

            return ! $this->serverRejectsLogins;
        });
        // A disconnect ends the streams of its session too. A test cannot
        // see the real one: under an open stream ext-ssh2 crashes PHP.
        $this->ssh2->method('disconnect')->willReturnCallback(function (object $session): bool {
            unset($this->transports[spl_object_id($session)]);
            if (isset($session->id)) {
                FakeSftpStreamWrapper::$deadHandles[$session->id] = true;
                $this->ended[$session->id] = FakeSftpStreamWrapper::$openStreams;
            }
            if ($this->disconnectThrows !== null) {
                throw $this->disconnectThrows;
            }

            return true;
        });
        $this->ssh2->method('sftp')->willReturnCallback(function (object $session): object|false {
            if ($this->subsystemFailures > 0) {
                --$this->subsystemFailures;

                return false;
            }
            $handle = new \stdClass();
            $handle->id = ++$this->sessions;
            $session->id = $handle->id;
            $this->moment('the SFTP subsystem is there');

            return $handle;
        });
        $this->ssh2->method('sftpStreamUri')->willReturnCallback($this->uri(...));
        $this->ssh2->method('sftpRealpath')->willReturnCallback(
            fn(object $h, string $p): string|false => $this->answers($h, 'sftpRealpath', $p)
                ? $this->fixture->sftpRealpath($p)
                : false,
        );
        $this->ssh2->method('sftpStat')->willReturnCallback(function (object $h, string $p): array|false {
            if ($p === '/') {
                $this->moment('ping()');
            }
            if (! $this->answers($h, 'sftpStat', $p) || isset($this->unstatable[$p])) {
                return false;
            }
            if ($p === '/' && $this->serverDeniesRootStat) {
                return false;
            }

            return $this->fixture->sftpStat($p);
        });
        $this->ssh2->method('sftpRename')->willReturnCallback(function (object $h, string $from, string $to): bool {
            $this->renames[] = [$from, $to];
            if (! $this->answers($h, 'sftpRename', $from)) {
                return false;
            }
            clearstatcache();

            // As OpenSSH's sftp-server does: an existing target is refused.
            $renamed = ! file_exists($this->fixture->rootDir . $to)
                && rename($this->fixture->rootDir . $from, $this->fixture->rootDir . $to);

            // As with mkdir: a drop at `sftpRenameAnswer` loses the answer.
            return $this->answers($h, 'sftpRenameAnswer', $from) && $renamed;
        });
        $this->ssh2->method('sftpMkdir')->willReturnCallback(
            function (object $h, string $p, int $mode, bool $recursive): bool {
                if (! $this->answers($h, 'sftpMkdir', $p)) {
                    return false;
                }
                $made = @mkdir($this->fixture->rootDir . $p, $mode, $recursive);

                // The answer comes back over the same session: a drop at
                // `sftpMkdirAnswer` loses it after the directory was made.
                return $this->answers($h, 'sftpMkdirAnswer', $p) && $made;
            },
        );
        $this->ssh2->method('sftpUnlink')->willReturnCallback(function (object $h, string $p): bool {
            if (! $this->answers($h, 'sftpUnlink', $p)) {
                return false;
            }
            if ($this->deleteThrows !== null) {
                throw $this->deleteThrows;
            }

            return ! $this->serverRefusesDeletes && @unlink($this->fixture->rootDir . $p);
        });
        $this->ssh2->method('sftpRmdir')->willReturnCallback(
            fn(object $h, string $p): bool => $this->answers($h, 'sftpRmdir', $p)
                && @rmdir($this->fixture->rootDir . $p),
        );
        // SCP runs on the SSH session, which carries the id of its SFTP handle.
        $this->ssh2->method('scpRecv')->willReturnCallback(
            fn(object $session, string $from, string $to): bool => $this->answers($session, 'scpRecv', $from)
                && copy($this->fixture->rootDir . $from, $to),
        );
        $this->ssh2->method('scpSend')->willReturnCallback(
            fn(object $session, string $from, string $to): bool => $this->answers($session, 'scpSend', $to)
                && copy($from, $this->fixture->rootDir . $to),
        );
    }

    // ─── downloadDirectory() ──────────────────────────────────────────

    public function testDownloadDirectoryDeliversTheWholeTreeWhenTheSessionDropsAfterTheFirstFile(): void
    {
        $this->plantTree();

        $result = $this->client()->downloadDirectory('/tree', $this->local(), $this->dropAfterFirstFile());

        $this->assertTreeArrived($result);
    }

    public function testDownloadDirectoryThrowsWithoutARetry(): void
    {
        $this->plantTree();
        $client = $this->client(new NoRetryPolicy());

        $this->expectException(ConnectionException::class);
        $client->downloadDirectory('/tree', $this->local(), $this->dropAfterFirstFile());
    }

    public function testDownloadDirectoryBestEffortListsEveryMissingEntryAsAFailureWithoutARetry(): void
    {
        $this->plantTree();

        $result = $this->client(new NoRetryPolicy())
            ->downloadDirectory('/tree', $this->local(), $this->dropAfterFirstFile(), bestEffort: true);

        self::assertSame(1, $result->filesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame(['/tree/b.txt', '/tree/nested', '/tree/z.txt'], $this->failedPaths($result));
        self::assertSame(
            array_fill(0, 3, ConnectionException::class),
            array_map(static fn(DirectoryFailure $f): string => $f->exceptionClass, $result->failures),
        );
    }

    /**
     * readdir() of /tree reports `.`, `..`, four names, then the end.
     *
     * @return iterable<string, array{int}>
     */
    public static function dropsInsideTheListing(): iterable
    {
        yield 'at the first name' => [3];
        yield 'in the middle' => [5];
        yield 'after the last name' => [7];
    }

    #[DataProvider('dropsInsideTheListing')]
    public function testDownloadDirectoryListsAgainWhenTheSessionDropsInsideAListing(int $readdir): void
    {
        $this->plantTree();
        $this->dropAt('readdir', '/tree', $readdir);

        $result = $this->client()->downloadDirectory('/tree', $this->local());

        $this->assertTreeArrived($result);
    }

    #[DataProvider('dropsInsideTheListing')]
    public function testDownloadDirectoryThrowsOnADropInsideAListingWithoutARetry(int $readdir): void
    {
        $this->plantTree();
        $this->dropAt('readdir', '/tree', $readdir);
        $client = $this->client(new NoRetryPolicy());

        $this->expectException(ConnectionException::class);
        $client->downloadDirectory('/tree', $this->local());
    }

    /**
     * Without a retry the rest of the tree is lost too, so the directory is
     * the last entry here: what is left is its own failure.
     */
    #[DataProvider('dropsInsideASmallListing')]
    public function testDownloadDirectoryBestEffortMakesADropInsideASubdirectorysListingOneFailure(int $readdir): void
    {
        $this->fixture->writeRemote('/tree/a.txt', 'a');
        $this->fixture->writeRemote('/tree/sub/x.txt', 'xx');
        $this->fixture->writeRemote('/tree/sub/y.txt', 'yyy');
        $this->dropAt('readdir', '/tree/sub', $readdir);

        $result = $this->client(new NoRetryPolicy())->downloadDirectory('/tree', $this->local(), bestEffort: true);

        self::assertSame(1, $result->filesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame(['/tree/sub'], $this->failedPaths($result));
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function dropsInsideASmallListing(): iterable
    {
        yield 'at the first name' => [3];
        yield 'in the middle' => [4];
        yield 'after the last name' => [5];
    }

    public function testDownloadDirectoryReconnectsWhenTheSessionDropsBetweenASubdirectorysTypeAndItsListing(): void
    {
        $this->plantTree();
        // opendir() is the first request of that listing: PHP answers its
        // stat() from the classification's lstat().
        $this->dropAt('opendir', '/tree/nested');

        $result = $this->client()->downloadDirectory('/tree', $this->local());

        $this->assertTreeArrived($result);
    }

    public function testDownloadDirectoryReconnectsWhenTheSessionDroppedBeforeTheCall(): void
    {
        $this->plantTree();
        $client = $this->client();
        $this->dropSession();

        $result = $client->downloadDirectory('/tree', $this->local());

        $this->assertTreeArrived($result);
    }

    public function testDownloadDirectoryReconnectsAtAFilesOwnStat(): void
    {
        $this->plantTree();
        // The classification asks lstat() only: this stat is download()'s.
        $this->dropAt('sftpStat', '/tree/b.txt');

        $result = $this->client()->downloadDirectory('/tree', $this->local());

        $this->assertTreeArrived($result);
    }

    public function testDownloadDirectoryBestEffortStopsAskingThePolicyWhenTheServerStaysGone(): void
    {
        $this->plantTree();
        $policy = $this->countingPolicy();

        $result = $this->client($policy)
            ->downloadDirectory('/tree', $this->local(), $this->dropAfterFirstFile(serverIsGone: true), bestEffort: true);

        self::assertSame(1, $result->filesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame(['/tree/b.txt', '/tree/nested', '/tree/z.txt'], $this->failedPaths($result));
        // The first entry uses the policy up. The others have no session
        // and must not sleep through the policy again.
        self::assertSame([1, 2, 3, 4, 5, 6], $policy->asked);
    }

    public function testDownloadDirectoryThrowsWhenTheServerStaysGone(): void
    {
        $this->plantTree();
        $client = $this->client();

        $this->expectException(ConnectionException::class);
        $client->downloadDirectory('/tree', $this->local(), $this->dropAfterFirstFile(serverIsGone: true));
    }

    public function testAFileThatArrivedBeforeTheDropIsNeitherAFailureNorWithoutItsBytes(): void
    {
        $this->fixture->writeRemote('/tree/only.txt', 'payload');

        $result = $this->client(new NoRetryPolicy())
            ->downloadDirectory('/tree', $this->local(), $this->dropAfterFirstFile(), bestEffort: true);

        self::assertSame(1, $result->filesTransferred);
        self::assertSame(7, $result->bytesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame([], $result->skipped);
    }

    public function testAFileItsListenerMovedAwayIsStillTransferred(): void
    {
        $this->fixture->writeRemote('/tree/only.txt', 'payload');
        $moveAway = fn(): bool => rename($this->local() . '/only.txt', $this->fixture->rootDir . '/moved.txt');

        $result = $this->client()
            ->downloadDirectory('/tree', $this->local(), $this->onFirst('completed', $moveAway), bestEffort: true);

        self::assertSame(1, $result->filesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame('payload', $this->fixture->readRemote('/moved.txt'));
    }

    public function testBytesTransferredIsNotASizePhpCachedDuringTheCopy(): void
    {
        $this->fixture->writeRemote('/tree/only.txt', 'payload');
        $client = $this->client()->setChunkSize(4);
        $cached = null;
        $statTheHalf = function () use (&$cached): void {
            $cached = filesize($this->local() . '/only.txt');
        };

        $result = $client->downloadDirectory('/tree', $this->local(), $this->onFirst('progress', $statTheHalf));

        self::assertSame(4, $cached);
        self::assertSame(7, $result->bytesTransferred);
    }

    // ─── a live server that cannot stat an entry ──────────────────────

    /**
     * @return iterable<string, array{bool}>
     */
    public static function rootStatAnswers(): iterable
    {
        yield 'the server allows a stat of /' => [false];
        yield 'the server denies a stat of /' => [true];
    }

    #[DataProvider('rootStatAnswers')]
    public function testAnEntryALiveServerCannotStatIsOtherAndSkippedWithoutAReconnect(bool $denied): void
    {
        $this->plantTree();
        $this->serverDeniesRootStat = $denied;
        $this->unstatable['/tree/b.txt'] = true;
        FakeSftpStreamWrapper::$statFailures['ssh2.sftp://1/tree/b.txt'] = true;
        $policy = $this->countingPolicy();
        $client = $this->client($policy);

        $result = $client->downloadDirectory('/tree', $this->local());
        $entries = $this->entries($client->walk('/tree'));

        self::assertSame(['/tree/b.txt'], $result->skipped);
        self::assertSame([], $result->failures);
        self::assertSame(\count(self::FILES) - 1, $result->filesTransferred);
        self::assertSame([EntryType::Other, null], $entries['/tree/b.txt']);
        self::assertSame(1, $this->sessions);
        self::assertSame([], $policy->asked);
    }

    // ─── walk() ───────────────────────────────────────────────────────

    public function testWalkYieldsEveryEntryWithItsTypeAndSizeWhenTheSessionDropsAfterTheFirst(): void
    {
        $this->plantTree();

        $entries = $this->entries($this->client()->walk('/tree'), dropAfterFirst: true);

        self::assertSame($this->wholeTree(), $entries);
        self::assertSame(2, $this->sessions);
    }

    public function testWalkThrowsWithoutARetry(): void
    {
        $this->plantTree();
        $walk = $this->client(new NoRetryPolicy())->walk('/tree');

        $this->expectException(ConnectionException::class);
        $this->entries($walk, dropAfterFirst: true);
    }

    #[DataProvider('dropsInsideTheListing')]
    public function testWalkListsAgainWhenTheSessionDropsInsideAListing(int $readdir): void
    {
        $this->plantTree();
        $this->dropAt('readdir', '/tree', $readdir);

        self::assertSame($this->wholeTree(), $this->entries($this->client()->walk('/tree')));
        self::assertSame(2, $this->sessions);
    }

    public function testWalkAsksAgainForASizeTheDropTook(): void
    {
        $this->plantTree();
        // The type came from lstat(); the first sftpStat is the size.
        $this->dropAt('sftpStat', '/tree/b.txt');

        self::assertSame($this->wholeTree(), $this->entries($this->client()->walk('/tree')));
        self::assertSame(2, $this->sessions);
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function dropsAmongLinks(): iterable
    {
        yield 'after the first entry' => [true];
        yield "at a link's target stat" => [false];
    }

    #[DataProvider('dropsAmongLinks')]
    public function testWalkFollowResolvesEveryLinkOnTheNewSession(bool $afterFirst): void
    {
        $expected = [];
        mkdir($this->fixture->rootDir . '/links');
        foreach (['a' => 'a', 'b' => 'bb', 'c' => 'ccc'] as $name => $contents) {
            $this->fixture->writeRemote('/targets/' . $name, $contents);
            symlink($this->fixture->rootDir . '/targets/' . $name, $this->fixture->rootDir . '/links/' . $name);
            $expected['/links/' . $name] = [EntryType::File, \strlen($contents)];
        }
        if (! $afterFirst) {
            $this->dropAt('sftpStat', '/links/b');
        }

        $entries = $this->entries($this->client()->walk('/links', SymlinkPolicy::Follow), $afterFirst);

        self::assertSame($expected, $entries);
        self::assertSame(2, $this->sessions);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function realpathsOfAFollowedWalk(): iterable
    {
        yield "the root's" => ['/links'];
        yield "a link's" => ['/links/sub'];
    }

    #[DataProvider('realpathsOfAFollowedWalk')]
    public function testWalkFollowAsksRealpathAgainOnTheNewSession(string $path): void
    {
        $this->fixture->writeRemote('/target/x.txt', 'x');
        mkdir($this->fixture->rootDir . '/links');
        symlink($this->fixture->rootDir . '/links', $this->fixture->rootDir . '/links/self');
        symlink($this->fixture->rootDir . '/target', $this->fixture->rootDir . '/links/sub');
        $this->dropAt('sftpRealpath', $path);

        $entries = $this->entries($this->client()->walk('/links', SymlinkPolicy::Follow));

        self::assertSame([
            '/links/sub/x.txt' => [EntryType::File, 1],
            '/links/sub' => [EntryType::Directory, null],
        ], $entries);
        self::assertSame(2, $this->sessions);
    }

    // ─── getFileList() ────────────────────────────────────────────────

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function dropsOfAListing(): iterable
    {
        yield 'before the call' => ['stat', 1];
        yield 'at opendir()' => ['opendir', 1];
        yield 'at the first name' => ['readdir', 3];
        yield 'in the middle' => ['readdir', 5];
        yield 'after the last name' => ['readdir', 7];
    }

    #[DataProvider('dropsOfAListing')]
    public function testGetFileListThrowsOnADroppedSessionAndDoesNotRetry(string $call, int $nth): void
    {
        $this->plantTree();
        $this->dropAt($call, '/tree', $nth);
        $client = $this->client();

        try {
            $client->getFileList('/tree');
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame(1, $this->sessions);
        }
    }

    public function testGetFileListOfAMissingDirectoryOnALiveSessionIsNotAConnectionProblem(): void
    {
        $client = $this->client();

        try {
            $client->getFileList('/missing');
            self::fail('expected RemoteFilesystemException');
        } catch (RemoteFilesystemException $e) {
            self::assertStringContainsString('does not exist', $e->getMessage());
            self::assertSame(1, $this->sessions);
        }
    }

    // ─── single transfers ─────────────────────────────────────────────

    public function testDownloadReconnectsWhenTheSessionDroppedBeforeTheCall(): void
    {
        $this->fixture->writeRemote('/x.txt', 'payload');
        $client = $this->client();
        $this->dropSession();

        $client->download('/x.txt', $this->fixture->rootDir . '/got.txt');

        self::assertSame('payload', $this->fixture->readRemote('/got.txt'));
        self::assertSame(2, $this->sessions);
    }

    public function testDownloadStopsWhenTheNewSessionShowsAnotherHostKey(): void
    {
        $this->fixture->writeRemote('/x.txt', 'payload');
        [$pinned, $other] = [str_repeat('a', 40), str_repeat('b', 40)];
        $this->ssh2->method('fingerprintFlags')->willReturn(1);
        $this->ssh2->method('fingerprint')->willReturnOnConsecutiveCalls($pinned, $other);
        $this->ssh2->expects(self::exactly(2))->method('connect');
        $policy = $this->countingPolicy();
        $client = new SftpClient(false, $this->ssh2, $policy);
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $client->connect(
            'example.com',
            expectedFingerprint: $pinned,
            fingerprintAlgorithm: FingerprintAlgorithm::Sha1,
        );
        $this->dropSession();

        try {
            $client->download('/x.txt', $this->fixture->rootDir . '/got.txt');
            self::fail('expected HostKeyVerificationException');
        } catch (HostKeyVerificationException) {
            // One question for the drop, none for the refused key.
            self::assertSame([1], $policy->asked);
            self::assertSame(1, $this->sessions);
            self::assertFalse($this->fixture->remoteExists('/got.txt'));
        }
    }

    public function testDownloadStreamReconnectsWhenTheSessionDroppedBeforeTheCall(): void
    {
        $this->fixture->writeRemote('/x.txt', 'payload');
        $client = $this->client();
        $sink = fopen('php://memory', 'w+b');
        self::assertNotFalse($sink);
        $this->dropSession();

        try {
            self::assertSame(7, $client->downloadStream('/x.txt', $sink));
            self::assertSame('payload', stream_get_contents($sink, offset: 0));
        } finally {
            fclose($sink);
        }
        self::assertSame(2, $this->sessions);
    }

    public function testResumeDownloadReconnectsWhenTheSessionDroppedBeforeTheCall(): void
    {
        $this->fixture->writeRemote('/x.txt', 'payload');
        $this->fixture->writeRemote('/got.txt', 'pay');
        $client = $this->client();
        $this->dropSession();

        $client->resumeDownload('/x.txt', $this->fixture->rootDir . '/got.txt');

        self::assertSame('payload', $this->fixture->readRemote('/got.txt'));
        self::assertSame(2, $this->sessions);
    }

    public function testUploadReconnectsWhenTheSessionDropsBeforeItsSizeCheck(): void
    {
        $this->fixture->writeRemote('/source.txt', 'payload');
        $client = $this->client()->enableFileSizeVerification()->disableAtomicUploads();
        $this->dropAt('sftpStat', '/x.txt');

        $client->upload($this->fixture->rootDir . '/source.txt', '/x.txt');

        self::assertSame('payload', $this->fixture->readRemote('/x.txt'));
        self::assertSame(2, $this->sessions);
    }

    public function testResumeUploadReconnectsWhenTheSessionDropsBeforeItsSizeCheck(): void
    {
        $this->fixture->writeRemote('/source.txt', 'payload');
        $client = $this->client()->enableFileSizeVerification();
        // The first stat of the partial looks for the offset to resume at.
        $this->dropAt('sftpStat', '/.x.txt.resume', 2);

        $client->resumeUpload($this->fixture->rootDir . '/source.txt', '/x.txt');

        self::assertSame('payload', $this->fixture->readRemote('/x.txt'));
        self::assertFalse($this->fixture->remoteExists('/.x.txt.resume'));
        self::assertSame(2, $this->sessions);
    }

    // ─── uploads: a drop at the final rename ──────────────────────────

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function uploadsAtTheirRename(): iterable
    {
        foreach (['upload', 'uploadStream', 'resumeUpload'] as $method) {
            yield $method . '() onto a new path' => [$method, false];
            yield $method . '() onto an existing file' => [$method, true];
        }
    }

    #[DataProvider('uploadsAtTheirRename')]
    public function testUploadArrivesWhenTheSessionDropsAtTheFinalRename(string $method, bool $exists): void
    {
        $client = $this->client();

        $this->sendWithADropAtTheRename($client, $method, $exists);

        self::assertSame('payload', $this->fixture->readRemote('/x.txt'));
        self::assertSame(2, $this->sessions);
    }

    #[DataProvider('uploadsAtTheirRename')]
    public function testUploadThrowsOnADropAtTheFinalRenameWithoutARetry(string $method, bool $exists): void
    {
        $client = $this->client(new NoRetryPolicy());

        try {
            $this->sendWithADropAtTheRename($client, $method, $exists);
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame($exists ? 'old' : false, $this->fixture->readRemote('/x.txt'));
            self::assertSame(1, $this->sessions);
        }
    }

    public function testUploadStreamFromAPipeIsNotRetriedWhenTheSessionDropsAtTheFinalRename(): void
    {
        $this->fixture->writeRemote('/x.txt', 'old');
        $pipe = popen('printf payload', 'r');
        self::assertNotFalse($pipe);
        $client = $this->client();
        $this->dropAtTheFirstRename();

        try {
            $client->uploadStream($pipe, '/x.txt');
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame('old', $this->fixture->readRemote('/x.txt'));
            self::assertSame(1, $this->sessions);
        } finally {
            pclose($pipe);
        }
    }

    // ─── uploads: a drop inside the hash ──────────────────────────────

    /**
     * @return iterable<string, array{string}>
     */
    public static function checkedMethods(): iterable
    {
        yield 'upload()' => ['upload'];
        yield 'resumeUpload()' => ['resumeUpload'];
    }

    #[DataProvider('checkedMethods')]
    public function testUploadArrivesWhenTheSessionDropsInsideTheHash(string $method): void
    {
        $this->fixture->writeRemote('/source.txt', 'payload');
        $this->fixture->writeRemote('/x.txt', 'old');
        $client = $this->client()->setRemoteHasher($this->hasherAcrossADrop());
        $progress = new RecordingProgressListener();

        $client->$method($this->fixture->rootDir . '/source.txt', '/x.txt', progress: $progress);

        self::assertSame('payload', $this->fixture->readRemote('/x.txt'));
        self::assertSame(2, $this->sessions);
        self::assertSame(['started', 'progress', 'completed'], $progress->eventNames());
    }

    #[DataProvider('checkedMethods')]
    public function testAMismatchAfterADropInsideTheHashLeavesNoPartialBehind(string $method): void
    {
        $this->fixture->writeRemote('/source.txt', 'payload');
        $this->fixture->writeRemote('/x.txt', 'old');
        $client = $this->client()->setRemoteHasher($this->hasherAcrossADrop(str_repeat('0', 64)));

        try {
            $client->$method($this->fixture->rootDir . '/source.txt', '/x.txt');
            self::fail('expected a checksum mismatch');
        } catch (TransferException $e) {
            self::assertStringStartsWith('Checksum mismatch', $e->getMessage());
        }

        self::assertSame(2, $this->sessions);
        self::assertSame('old', $this->fixture->readRemote('/x.txt'));
        self::assertSame(['.', '..', 'source.txt', 'x.txt'], scandir($this->fixture->rootDir));
    }

    // ─── a server that is away for a while (#84) ──────────────────────

    /**
     * Every call that runs in the retry loop, for {@see transferWhole()}.
     *
     * @return iterable<string, array{string}>
     */
    public static function retriedCalls(): iterable
    {
        $calls = [
            'upload()',
            'uploadStream()',
            'resumeUpload()',
            'scpUpload()',
            'download()',
            'downloadStream()',
            'resumeDownload()',
            'scpDownload()',
            'walk()',
            'downloadDirectory()',
            'uploadDirectory()',
            'uploadDirectory() with Skip',
        ];
        foreach ($calls as $call) {
            yield $call => [$call];
        }
    }

    #[DataProvider('retriedCalls')]
    public function testARefusedReconnectIsAFailedAttemptAndTheCallGoesOn(string $call): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        $this->dropSession();
        $this->refusals = 2;

        $this->transferWhole($client, $call);

        self::assertSame([1, 2, 3], $policy->asked);
        self::assertSame(2, $this->sessions);
        self::assertSame(4, $this->connects);
    }

    /** Back after 60 ms: the second reconnect finds it only if both came after their delay of 40 ms. */
    public function testTheDelaysOfThePolicyAreTheTimeTheServerHas(): void
    {
        $client = $this->client(new ExponentialBackoffRetryPolicy(maxRetries: 2, baseMs: 40, maxMs: 40, jitter: 0.0));
        $this->dropSession();
        $this->backAt = hrtime(true) + 60_000_000;

        $this->transferWhole($client, 'upload()');

        self::assertSame(2, $this->sessions);
    }

    #[DataProvider('retriedCalls')]
    public function testThePolicyIsUsedUpWhenTheServerStaysGone(string $call): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        $this->dropSession();
        $this->serverIsGone = true;

        try {
            $this->transferWhole($client, $call);
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([1, 2, 3, 4, 5, 6], $policy->asked);
            self::assertSame(6, $this->connects);
        }
    }

    public function testAServerWhoseSftpSubsystemFailsIsAskedAgain(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        $this->dropSession();
        $this->subsystemFailures = 2;

        $this->transferWhole($client, 'upload()');

        self::assertSame([1, 2, 3], $policy->asked);
        self::assertSame(2, $this->sessions);
        self::assertSame(4, $this->connects);
    }

    public function testUploadStreamStartsAgainWhereTheStreamWasAfterRefusedReconnects(): void
    {
        $stream = fopen('php://memory', 'w+b');
        self::assertNotFalse($stream);
        fwrite($stream, 'HEADpayload');
        fseek($stream, 4);
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setChunkSize(4);
        $this->refusals = 2;

        $client->uploadStream($stream, '/to.txt', progress: $this->onFirst('progress', $this->dropSession(...)));

        self::assertSame('payload', $this->fixture->readRemote('/to.txt'));
        self::assertSame([1, 2, 3], $policy->asked);
        self::assertSame(2, $this->sessions);
    }

    public function testAPipeTheCopyHasNotReachedIsSentAfterRefusedReconnects(): void
    {
        $pipe = popen('printf payload', 'r');
        self::assertNotFalse($pipe);
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        $this->dropSession();
        $this->refusals = 2;

        try {
            $client->uploadStream($pipe, '/to.txt');
        } finally {
            pclose($pipe);
        }

        self::assertSame('payload', $this->fixture->readRemote('/to.txt'));
        self::assertSame([1, 2, 3], $policy->asked);
    }

    public function testAPipeInTheMiddleOfTheCopyIsNotWorthAReconnect(): void
    {
        $pipe = popen('printf payload', 'r');
        self::assertNotFalse($pipe);
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setChunkSize(4);

        try {
            $client->uploadStream($pipe, '/to.txt', progress: $this->onFirst('progress', $this->dropSession(...)));
            self::fail('expected TransferException');
        } catch (TransferException) {
            self::assertSame([1], $policy->asked);
            self::assertSame(1, $this->connects);
        } finally {
            pclose($pipe);
        }
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function callsWithoutASession(): iterable
    {
        foreach (['never connected', 'closed', 'given up by the policy'] as $state) {
            foreach (self::retriedCalls() as [$call]) {
                yield $call . ', ' . $state => [$call, $state];
            }
        }
    }

    #[DataProvider('callsWithoutASession')]
    public function testACallWithoutASessionFailsAtOnce(string $call, string $state): void
    {
        $policy = $this->countingPolicy();
        $client = new SftpClient(false, $this->ssh2, $policy);
        if ($state !== 'never connected') {
            $client = $this->client($policy);
        }
        if ($state === 'closed') {
            $client->close();
        }
        if ($state === 'given up by the policy') {
            $this->loseTheServer($client);
            $this->serverIsGone = false;
            $policy->asked = [];
        }
        $connects = $this->connects;

        try {
            $this->transferWhole($client, $call);
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
            self::assertSame([], $policy->asked);
            self::assertSame($connects, $this->connects);
        }
    }

    public function testAClientItsListenerClosedIsNotRetried(): void
    {
        $this->fixture->writeRemote('/from.txt', 'payload');
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setChunkSize(4);
        $close = function () use ($client): void {
            $this->dropSession();
            $client->close();
        };

        try {
            $client->upload($this->fixture->rootDir . '/from.txt', '/to.txt', $this->onFirst('progress', $close));
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([], $policy->asked);
            self::assertSame(1, $this->connects);
        }
    }

    /** The hasher calls the client, so its retry loop runs inside the upload's. */
    public function testAHasherThatUsedThePolicyUpDoesNotStartItAgain(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setRemoteHasher($this->hasherAcrossADrop());
        $this->serverIsGone = true;

        try {
            $this->transferWhole($client, 'upload()');
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([1, 2, 3, 4, 5, 6], $policy->asked);
            self::assertSame(6, $this->connects);
        }
    }

    public function testUploadArrivesWhenAHasherWaitsForTheServer(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setRemoteHasher($this->hasherAcrossADrop());
        $this->refusals = 2;

        $this->transferWhole($client, 'upload()');

        self::assertSame([1, 2, 3], $policy->asked);
        self::assertSame(2, $this->sessions);
    }

    public function testARejectedLoginAtAReconnectIsNotRetried(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        $this->dropSession();
        $this->serverRejectsLogins = true;

        try {
            $this->transferWhole($client, 'download()');
            self::fail('expected AuthenticationException');
        } catch (AuthenticationException) {
            self::assertSame([1], $policy->asked);
            self::assertSame(2, $this->connects);
        }
    }

    public function testAnotherHostKeyAfterARefusedReconnectIsNotRetried(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->clientThatMeetsAnotherKey($policy);
        $this->dropSession();
        $this->refusals = 1;

        try {
            $this->transferWhole($client, 'download()');
            self::fail('expected HostKeyVerificationException');
        } catch (HostKeyVerificationException) {
            self::assertSame([1, 2], $policy->asked);
            self::assertSame(3, $this->connects);
        }
    }

    public function testAHasherThatMeetsAnotherHostKeyEndsTheUpload(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->clientThatMeetsAnotherKey($policy)->setRemoteHasher($this->hasherAcrossADrop());

        try {
            $this->transferWhole($client, 'upload()');
            self::fail('expected HostKeyVerificationException');
        } catch (HostKeyVerificationException) {
            self::assertSame([1], $policy->asked);
            self::assertSame(2, $this->connects);
        }
    }

    public function testDownloadDirectoryBestEffortMeetsAnotherHostKeyOnce(): void
    {
        $this->plantTree();
        $policy = $this->countingPolicy();
        $client = $this->clientThatMeetsAnotherKey($policy);

        $result = $client->downloadDirectory('/tree', $this->local(), $this->dropAfterFirstFile(), bestEffort: true);

        self::assertSame(
            [HostKeyVerificationException::class, ConnectionException::class, ConnectionException::class],
            $this->failureClasses($result),
        );
        self::assertSame([1], $policy->asked);
        self::assertSame(2, $this->connects);
    }

    /**
     * @return iterable<string, array{bool, int, list<int>}>
     */
    public static function connectsOfAConnectedClient(): iterable
    {
        yield 'its session is dead, one refusal' => [true, 1, [1]];
        yield 'its session is dead, three refusals' => [true, 3, [1, 2, 3]];
        yield 'its session is alive, one refusal' => [false, 1, [1]];
    }

    /** @param list<int> $asked */
    #[DataProvider('connectsOfAConnectedClient')]
    public function testConnectOpensOneNewSession(bool $dead, int $refusals, array $asked): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        if ($dead) {
            $this->dropSession();
        }
        $this->refusals = $refusals;

        $client->connect('example.com');

        self::assertSame(2, $this->sessions);
        self::assertSame($refusals + 2, $this->connects);
        self::assertSame($asked, $policy->asked);
    }

    /**
     * @return iterable<string, array{string, bool, bool, class-string<SshException>}>
     */
    public static function connectsThatFail(): iterable
    {
        yield 'another server is away, the session is alive'
            => ['other.example.com', false, false, ConnectionException::class];
        yield 'the same server is away, the session is alive'
            => ['example.com', false, false, ConnectionException::class];
        yield 'the same server is away, the session dropped'
            => ['example.com', true, false, ConnectionException::class];
        yield 'another server rejects the login, the session is alive'
            => ['other.example.com', false, true, AuthenticationException::class];
    }

    /** @param class-string<SshException> $exception */
    #[DataProvider('connectsThatFail')]
    public function testAConnectThatFailedLeavesNoSession(
        string $host,
        bool $dead,
        bool $rejected,
        string $exception,
    ): void {
        $this->fixture->writeRemote('/from.txt', 'payload');
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        if ($dead) {
            $this->dropSession();
        }
        $this->serverIsGone = ! $rejected;
        $this->serverRejectsLogins = $rejected;

        try {
            $client->connect($host);
            self::fail('expected ' . $exception);
        } catch (SshException $e) {
            self::assertInstanceOf($exception, $e);
        }
        // Every server answers again, so a client that kept the old session
        // or that reconnects would send the file.
        $this->serverIsGone = false;
        $this->serverRejectsLogins = false;
        $policy->asked = [];
        $connects = $this->connects;

        try {
            $client->upload($this->fixture->rootDir . '/from.txt', '/to.txt');
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
        }
        self::assertSame([], $policy->asked);
        self::assertSame($connects, $this->connects);
        self::assertFileDoesNotExist($this->fixture->rootDir . '/to.txt');
    }

    /**
     * @return iterable<string, array{string, ?string, class-string<\Exception>}>
     */
    public static function connectsThatAreRefused(): iterable
    {
        yield 'a malformed pin' => ['other.example.com', 'not-a-pin', ConfigurationException::class];
        yield 'a credentials loader that throws' => ['unknown.example.com', null, \DomainException::class];
    }

    /** @param class-string<\Exception> $exception */
    #[DataProvider('connectsThatAreRefused')]
    public function testARefusedConnectLeavesTheClientAsItWas(string $host, ?string $pin, string $exception): void
    {
        $this->fixture->writeRemote('/from.txt', 'payload');
        $this->ssh2->method('fingerprintFlags')->willReturn(1);
        $client = new SftpClient(false, $this->ssh2, $this->countingPolicy());
        $client->setLogger($this->logger);
        $client->setCredentialsLoader(new class implements CredentialsLoaderInterface {
            public function load(string $host): CredentialsInterface
            {
                if ($host === 'unknown.example.com') {
                    throw new \DomainException('No credentials for ' . $host . '.');
                }

                return Credentials::withPassword('user-of-' . $host, 'secret');
            }
        });
        $client->connect('example.com');

        try {
            $client->connect($host, 2222, expectedFingerprint: $pin, fingerprintAlgorithm: FingerprintAlgorithm::Sha1);
            self::fail('expected ' . $exception);
        } catch (ConfigurationException | \DomainException $e) {
            self::assertInstanceOf($exception, $e);
        }
        $this->dropSession();
        $client->upload($this->fixture->rootDir . '/from.txt', '/to.txt');

        self::assertSame(array_fill(0, 2, 'user-of-example.com@example.com:22'), $this->logins);
        $hosts = array_map(static fn(array $r): mixed => $r['context']['host'] ?? null, $this->logger->records);
        self::assertSame(['example.com'], array_values(array_unique($hosts)));
        self::assertSame('payload', $this->fixture->readRemote('/to.txt'));
    }

    public function testAListenerThatConnectsAgainInTheMiddleOfACopyDoesNotBreakTheUpload(): void
    {
        $this->fixture->writeRemote('/from.txt', 'payload');
        $client = $this->client(new NoRetryPolicy())->setChunkSize(4);
        $connect = function () use ($client): void {
            $client->connect('example.com');
        };

        $client->upload($this->fixture->rootDir . '/from.txt', '/to.txt', $this->onFirst('progress', $connect));

        self::assertSame(2, $this->sessions);
        self::assertSame('payload', $this->fixture->readRemote('/to.txt'));
    }

    public function testAListenersConnectThatFailsEndsTheUploadWithoutASession(): void
    {
        $this->fixture->writeRemote('/from.txt', 'payload');
        $client = $this->client(new NoRetryPolicy())->setChunkSize(4);
        $failed = false;
        $connect = function () use ($client, &$failed): void {
            $this->serverIsGone = true;

            try {
                $client->connect('example.com');
            } catch (ConnectionException) {
                $failed = true;
            }
        };

        try {
            $client->upload($this->fixture->rootDir . '/from.txt', '/to.txt', $this->onFirst('progress', $connect));
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
        }
        self::assertTrue($failed);
        self::assertFileDoesNotExist($this->fixture->rootDir . '/to.txt');
    }

    // ─── close() and connect() while a call runs (#97, #102) ──────────

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function transfersWithAListener(): iterable
    {
        foreach (self::STOPPED_AT as $call => $events) {
            foreach (array_keys($events) as $event) {
                yield $call . ' at ' . $event => [$call, $event];
            }
        }
    }

    #[DataProvider('transfersWithAListener')]
    public function testACloseInAListenerStopsTheTransferAndEndsTheSessionAfterIt(string $call, string $event): void
    {
        $opened = 0;
        FakeSftpStreamWrapper::$beforeCall = function (string $made) use (&$opened): void {
            $opened += $made === 'open' ? 1 : 0;
        };
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setChunkSize(2);
        $endedInside = null;
        $close = function () use ($client, &$endedInside): void {
            $client->close();
            $endedInside = $this->ended;
        };

        try {
            $this->transferWhole($client, $call, $this->onFirst($event, $close));
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
        }

        self::assertSame([], $endedInside);
        self::assertSame([1 => 0], $this->ended);
        self::assertSame(self::STOPPED_AT[$call][$event], $this->written());
        self::assertSame($event === 'started' ? 0 : 1, $opened);
        self::assertSame([], $policy->asked);
        self::assertSame(1, $this->connects);
    }

    /** With atomic uploads on, the rename would find the session gone anyway. */
    public function testACloseAfterTheLastChunkStopsAnUploadThatHasNoRename(): void
    {
        $client = $this->client()->disableAtomicUploads();

        try {
            $this->transferWhole($client, 'upload()', $this->onFirst('progress', $client->close(...)));
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame(['payload'], $this->written());
            self::assertSame([1 => 0], $this->ended);
        }
    }

    /** A handler runs wherever the signal finds the call: here inside a read, without a listener. */
    public function testACloseInASignalHandlerStopsTheTransferAndEndsTheSessionAfterIt(): void
    {
        $client = $this->client()->setChunkSize(2);
        $endedInside = null;
        FakeSftpStreamWrapper::$beforeCall = function (string $made) use ($client, &$endedInside): void {
            if ($made === 'read') {
                $client->close();
                $endedInside ??= $this->ended;
            }
        };

        try {
            $this->transferWhole($client, 'download()');
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([], $endedInside);
            self::assertSame([1 => 0], $this->ended);
            self::assertSame(['pa'], $this->written());
        }
    }

    /**
     * The calls that are no transfer, and every kind of request each one
     * makes. The handler runs right before that request, which is also right
     * after the one before it.
     *
     * @return iterable<string, array{string, string, int, mixed}> the call, the request and its number, and what
     *         the call returns: null for the client itself, a class for what it throws
     */
    public static function requestsOfTheOtherCalls(): iterable
    {
        $stopped = ConnectionException::class;
        yield 'getFileList() at its stat' => ['getFileList()', 'stat', 1, $stopped];
        yield 'getFileList() at opendir()' => ['getFileList()', 'opendir', 1, $stopped];
        yield 'getFileList() at a name' => ['getFileList()', 'readdir', 4, $stopped];
        yield 'getFileList() at its last request' => ['getFileList()', 'sftpStat', 1, ['a.txt', 'b.txt', 'nested', 'z.txt']];
        yield 'getFileList() of a relative path, at REALPATH' => ['getFileList(), relative', 'sftpRealpath', 1, $stopped];
        yield 'walk() at a name' => ['walk()', 'readdir', 4, $stopped];
        yield 'remove() at its stat' => ['remove()', 'sftpStat', 1, null];
        yield 'remove() at the delete' => ['remove()', 'sftpUnlink', 1, null];
        yield 'remove() of a missing file' => ['remove(), missing', 'sftpStat', 1, RemoteFilesystemException::class];
        yield 'rename() at its stat' => ['rename()', 'sftpStat', 1, null];
        yield 'rename() at the rename' => ['rename()', 'sftpRename', 1, null];
        yield 'fileExists()' => ['fileExists()', 'stat', 1, true];
        yield 'fileExists() of a relative path, at REALPATH' => ['fileExists(), relative', 'sftpRealpath', 1, true];
        yield 'fileExists() of a relative path, at its stat' => ['fileExists(), relative', 'stat', 1, true];
        yield 'stat()' => ['stat()', 'sftpStat', 1, 1];
        yield 'makeDirectory()' => ['makeDirectory()', 'sftpMkdir', 1, null];
        yield 'removeDirectory()' => ['removeDirectory()', 'sftpRmdir', 1, null];
        yield 'ping()' => ['ping()', 'sftpStat', 1, true];
    }

    #[DataProvider('requestsOfTheOtherCalls')]
    public function testACloseInASignalHandlerEndsTheSessionAfterTheCall(
        string $call,
        string $request,
        int $nth,
        mixed $expected,
    ): void {
        $this->plantTree();
        mkdir($this->fixture->rootDir . '/empty');
        $before = $this->remotePaths();
        $client = $this->client();
        $signal = $this->signalAt($request, $nth, $client->close(...));

        try {
            $result = match ($call) {
                'getFileList()' => $client->getFileList('/tree'),
                'getFileList(), relative' => $client->getFileList('tree'),
                'walk()' => $this->entries($client->walk('/tree')),
                'remove()' => $client->remove('/tree/a.txt'),
                'remove(), missing' => $client->remove('/missing'),
                'rename()' => $client->rename('/tree/a.txt', '/tree/new.txt'),
                'fileExists()' => $client->fileExists('/tree/a.txt'),
                'fileExists(), relative' => $client->fileExists('tree/a.txt'),
                'stat()' => $client->stat('/tree/a.txt')['size'],
                'makeDirectory()' => $client->makeDirectory('/made'),
                'removeDirectory()' => $client->removeDirectory('/empty'),
                'ping()' => $client->ping(),
            };
        } catch (ConnectionException|RemoteFilesystemException $e) {
            $result = $e::class;
        }

        self::assertSame($expected ?? $client, $result);
        self::assertSame([], $signal->endedInside);
        self::assertSame([1 => 0], $this->ended);
        self::assertLessThan(2, $signal->namesAfter, 'the listing reads on after the close()');
        self::assertSame(1, $this->connects);
        self::assertFalse($client->ping());
        $after = $this->remotePaths();
        [$gone, $new] = match ($call) {
            'remove()' => [['/tree/a.txt'], []],
            'rename()' => [['/tree/a.txt'], ['/tree/new.txt']],
            'makeDirectory()' => [[], ['/made']],
            'removeDirectory()' => [['/empty'], []],
            default => [[], []],
        };
        self::assertSame($gone, array_values(array_diff($before, $after)));
        self::assertSame($new, array_values(array_diff($after, $before)));
    }

    /**
     * @return iterable<string, array{string, int, bool, list<string>}> the request and its number, whether the
     *         handler connects again, and what is left on the server
     */
    public static function requestsOfATreeRemoval(): iterable
    {
        $tree = [
            '/tree',
            '/tree/a.txt',
            '/tree/b.txt',
            '/tree/nested',
            '/tree/nested/d.txt',
            '/tree/nested/deep',
            '/tree/nested/deep/e.txt',
            '/tree/z.txt',
        ];
        $withoutFirst = array_values(array_diff($tree, ['/tree/a.txt']));
        $fromNested = array_values(array_diff($withoutFirst, ['/tree/b.txt']));
        foreach (['close()' => false, 'close() and connect()' => true] as $handler => $reconnects) {
            yield $handler . ' in the first listing' => ['readdir', 4, $reconnects, $tree];
            yield $handler . ' at the type of the first file' => ['lstat', 1, $reconnects, $tree];
            yield $handler . ' at the first delete' => ['sftpUnlink', 1, $reconnects, $withoutFirst];
            yield $handler . ' at the type of a directory' => ['lstat', 3, $reconnects, $fromNested];
            yield $handler . ' in the listing of a subdirectory' => ['readdir', 9, $reconnects, $fromNested];
            yield $handler . ' at the first rmdir' => ['sftpRmdir', 1, $reconnects, ['/tree', '/tree/z.txt']];
            // No entry is left to read: only the root is still to go.
            yield $handler . ' at the last file' => ['sftpUnlink', 5, $reconnects, []];
            yield $handler . ' at the last request' => ['sftpRmdir', 3, $reconnects, []];
        }
    }

    /**
     * After a connect() as well: the client can be on another server then,
     * and the same paths there are not the caller's to lose.
     *
     * @param list<string> $left
     */
    #[DataProvider('requestsOfATreeRemoval')]
    public function testACloseInASignalHandlerStopsATreeRemoval(
        string $request,
        int $nth,
        bool $reconnects,
        array $left,
    ): void {
        $this->plantTree();
        $client = $this->client();
        $signal = $this->signalAt($request, $nth, static function () use ($client, $reconnects): void {
            $client->close();
            if ($reconnects) {
                $client->connect('other.example.com');
            }
        });

        try {
            $client->removeDirectoryTree('/tree');
            $stopped = false;
        } catch (ConnectionException) {
            $stopped = true;
        }

        self::assertSame($left !== [], $stopped);
        self::assertSame($left, $this->remotePaths());
        self::assertSame([], array_diff($signal->deletedOver, ['1']));
        self::assertSame([], $signal->endedInside);
        self::assertSame([1 => 0], $this->ended);
        self::assertSame($reconnects, $client->ping());
    }

    /** Another server can have another login directory. */
    public function testAConnectInASignalHandlerDoesNotKeepTheLoginDirectoryOfTheOldSession(): void
    {
        $this->plantTree();
        $client = $this->client();
        $askedOver = [];
        FakeSftpStreamWrapper::$beforeCall = static function (string $made, string $uri) use ($client, &$askedOver): void {
            if ($made === 'sftpRealpath') {
                $askedOver[] = (string) parse_url($uri, PHP_URL_HOST);
                if (\count($askedOver) === 1) {
                    $client->close()->connect('other.example.com');
                }
            }
        };

        self::assertTrue($client->fileExists('tree/a.txt'));
        self::assertSame(['1'], $askedOver);
        self::assertTrue($client->fileExists('tree/a.txt'));
        self::assertTrue($client->fileExists('tree/b.txt'));
        self::assertSame(['1', '2'], $askedOver);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function callsWithAListener(): iterable
    {
        yield from self::transfersWithAListener();
        foreach (['downloadDirectory()', 'uploadDirectory()'] as $call) {
            foreach (['started', 'progress'] as $event) {
                yield $call . ' at ' . $event => [$call, $event];
            }
        }
    }

    #[DataProvider('callsWithAListener')]
    public function testACloseAndAConnectInOneListenerDoNotBreakTheTransfer(string $call, string $event): void
    {
        $client = $this->client(new NoRetryPolicy())->setChunkSize(2);
        $endedInside = null;
        $reopen = function () use ($client, &$endedInside): void {
            $client->close()->connect('example.com');
            $endedInside = $this->ended;
        };

        $this->transferWhole($client, $call, $this->onFirst($event, $reopen));

        self::assertSame([], $endedInside);
        self::assertSame([1 => 0], $this->ended);
        self::assertSame(2, $this->sessions);
        self::assertTrue($client->ping());
    }

    /** Each warning names the server its session was on, not the one the client is on by then. */
    public function testEverySessionClosedInOneListenerIsEnded(): void
    {
        $this->disconnectThrows = new \RuntimeException('peer gone');
        $client = $this->client();
        $close = static function () use ($client): void {
            $client->close()->connect('other.example.com', 2222)->close();
        };

        try {
            $this->transferWhole($client, 'upload()', $this->onFirst('progress', $close));
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([1 => 0, 2 => 0], $this->ended);
        }
        $scopes = [];
        foreach (['debug' => 'SSH disconnect', 'warning' => 'SSH disconnect threw'] as $level => $message) {
            foreach ($this->logger->at($level) as $record) {
                if (str_starts_with($record['message'], $message)) {
                    $context = $record['context'];
                    $scopes[$level][] = [$context['host'], $context['port'], $context['correlation_id']];
                }
            }
        }
        self::assertSame(['example.com', 'other.example.com'], array_column($scopes['debug'], 0));
        self::assertSame($scopes['debug'], $scopes['warning']);
    }

    public function testACloseAfterATransferInsideAListenerWaitsForTheOuterTransfer(): void
    {
        $this->fixture->writeRemote('/inner.txt', 'inner');
        $client = $this->client();
        $endedInside = null;
        $close = function () use ($client, &$endedInside): void {
            $client->download('/inner.txt', $this->fixture->rootDir . '/inner-copy.txt')->close();
            $endedInside = $this->ended;
        };

        try {
            $this->transferWhole($client, 'upload()', $this->onFirst('progress', $close));
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([], $endedInside);
            self::assertSame([1 => 0], $this->ended);
        }
    }

    public function testACloseAfterACallThatFailedEndsTheSessionAtOnce(): void
    {
        $client = $this->client(new NoRetryPolicy());

        try {
            $client->download('/missing.txt', $this->local());
            self::fail('expected TransferException');
        } catch (TransferException) {
            self::assertSame([], $this->ended);
        }
        $client->close();

        self::assertSame([1 => 0], $this->ended);
    }

    public function testConnectEndsTheSessionItReplaces(): void
    {
        $client = $this->client();

        $client->connect('example.com');

        self::assertSame([1 => 0], $this->ended);
        self::assertTrue($client->ping());
    }

    public function testAConnectThatFailsEndsTheSessionTheClientHad(): void
    {
        $client = $this->client(new NoRetryPolicy());
        $this->serverIsGone = true;

        try {
            $client->connect('example.com');
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([1 => 0], $this->ended);
        }
    }

    #[DataProvider('transfersWithAListener')]
    public function testAConnectThatFailsInAListenerStopsTheTransfer(string $call, string $event): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setChunkSize(2);
        $endedInside = null;
        $connect = function () use ($client, &$endedInside): void {
            $this->serverIsGone = true;

            try {
                $client->connect('example.com');
                self::fail('expected ConnectionException');
            } catch (ConnectionException) {
                $endedInside = $this->ended;
            }
            // It answers again, so a transfer that asked the policy would arrive.
            $this->serverIsGone = false;
        };

        try {
            $this->transferWhole($client, $call, $this->onFirst($event, $connect));
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
        }

        self::assertSame([], $endedInside);
        self::assertSame([1 => 0], $this->ended);
        self::assertSame(self::STOPPED_AT[$call][$event], $this->written());
        self::assertSame([1, 2, 3, 4, 5, 6], $policy->asked, 'only the connect() asks');
        self::assertSame(1, $this->sessions);
    }

    public function testADropAtEveryAttemptUsesThePolicyUp(): void
    {
        FakeSftpStreamWrapper::$beforeCall = function (string $made): void {
            if ($made === 'open') {
                $this->dropSession();
            }
        };
        $policy = $this->countingPolicy();
        $client = $this->client($policy);

        try {
            $this->transferWhole($client, 'upload()');
            self::fail('expected TransferException');
        } catch (TransferException) {
            self::assertSame([1, 2, 3, 4, 5, 6], $policy->asked);
            self::assertSame(6, $this->sessions);
        }
    }

    public function testFailuresOnTheNewSessionAreRetriedOnIt(): void
    {
        $opens = 0;
        FakeSftpStreamWrapper::$beforeCall = function (string $made, string $uri) use (&$opens): void {
            if ($made !== 'open' || ++$opens > 3) {
                return;
            }
            if ($opens === 1) {
                $this->dropSession();
            }
            FakeSftpStreamWrapper::$openFailures[$uri] = true;
        };
        $policy = $this->countingPolicy();
        $client = $this->client($policy);

        $this->transferWhole($client, 'upload()');

        self::assertSame([1, 2, 3], $policy->asked);
        self::assertSame(2, $this->sessions);
        self::assertSame(2, $this->connects);
    }

    // ─── close() while a call has no session (#104) ───────────────────

    /**
     * @return iterable<string, array{string}>
     */
    public static function callsThatConnect(): iterable
    {
        yield from self::retriedCalls();
        yield 'connect()' => ['connect()'];
    }

    #[DataProvider('callsThatConnect')]
    public function testACloseAfterARefusedConnectStopsTheCall(string $call): void
    {
        $policy = $this->countingPolicy();
        $client = $this->clientWithoutASession($call, $policy);
        $this->refusals = 1;
        $question = $call === 'connect()' ? 1 : 2;
        $connects = $this->connects + 1;
        $this->atMoment('question ' . $question, $client->close(...));

        try {
            $this->transferWhole($client, $call);
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
        }

        self::assertSame(range(1, $question), $policy->asked);
        self::assertSame($connects, $this->connects);
        self::assertFalse($client->ping());
    }

    /**
     * Where a signal can find a call that has no session or is about to
     * lose it. `upload()` starts on a session that has dropped.
     *
     * @return iterable<string, array{string, string}>
     */
    public static function momentsWithoutASession(): iterable
    {
        $moments = [
            'question 1',
            'ping()',
            'session looks dead, reconnecting',
            'connect() is refused',
            'connect() is done',
            'the login is done',
            'the SFTP subsystem is there',
            'SSH connect ok',
        ];
        foreach ($moments as $moment) {
            yield 'upload(): ' . $moment => ['upload()', $moment];
        }
        foreach (array_diff($moments, ['ping()', 'session looks dead, reconnecting']) as $moment) {
            yield 'connect(): ' . $moment => ['connect()', $moment];
        }
    }

    #[DataProvider('momentsWithoutASession')]
    public function testACloseWhileASessionIsDueStopsTheCallAndLeavesNoSession(string $call, string $moment): void
    {
        $policy = $this->countingPolicy();
        $client = $this->clientWithoutASession($call, $policy, $moment);
        $state = fn(): array => [
            $this->connects,
            $policy->asked,
            array_keys(array_column($this->logger->records, 'message'), 'session looks dead, reconnecting', true),
        ];
        $closed = null;
        $this->atMoment($moment, static function () use ($client, $state, &$closed): void {
            $client->close();
            $closed = $state();
        });

        try {
            $this->transferWhole($client, $call);
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString(
                $moment === 'connect() is refused' ? 'Could not connect' : 'Call connect() first',
                $e->getMessage(),
            );
        }

        self::assertSame($closed, $state(), 'no connect, question or record of a reconnect after the close()');
        self::assertSame([], $this->openSessions());
        self::assertFalse($client->ping());
    }

    #[DataProvider('momentsWithoutASession')]
    public function testACloseAndAConnectWhileASessionIsDueGiveTheCallThatSession(string $call, string $moment): void
    {
        $client = $this->clientWithoutASession($call, $this->countingPolicy(), $moment);
        $connects = null;
        $this->atMoment($moment, function () use ($client, &$connects): void {
            $client->close()->connect('other.example.com');
            $connects = $this->connects;
        });

        $this->transferWhole($client, $call);

        self::assertSame($connects, $this->connects);
        self::assertSame(['other.example.com:22'], $this->openSessions());
        self::assertTrue($client->ping());
    }

    /**
     * @return iterable<string, array{string, ?string, ?string, list<string>}> the moment, the pin of the call, the
     *         pin of the handler, and the logins on the first server after the drop
     */
    public static function pinsOfTwoServers(): iterable
    {
        [$first, $other] = [str_repeat('a', 40), str_repeat('b', 40)];
        yield 'the call has a pin, its connect() is done' => ['connect() is done', $first, null, []];
        yield 'the handler has a pin, connect() is done' => ['connect() is done', null, $other, []];
        // Its own key is the right one, so this login gives nothing away.
        $login = ['alice@example.com:22'];
        yield 'the call has a pin, its key is read' => ['the host key is read', $first, null, $login];
        yield 'both have a pin, the key of the call is read' => ['the host key is read', $first, $other, $login];
    }

    /**
     * The handler connects to another server while the call opens a session
     * to its own: neither is checked with the pin of the other.
     *
     * @param list<string> $loginsAfterTheDrop
     */
    #[DataProvider('pinsOfTwoServers')]
    public function testAConnectToAnotherServerDoesNotMixTheHostKeys(
        string $moment,
        ?string $pin,
        ?string $otherPin,
        array $loginsAfterTheDrop,
    ): void {
        $this->ssh2->method('fingerprintFlags')->willReturn(1);
        $this->ssh2->method('fingerprint')->willReturnCallback(function (object $session): string {
            $this->moment('the host key is read');

            return str_repeat($session->address === 'example.com:22' ? 'a' : 'b', 40);
        });
        $client = new SftpClient(false, $this->ssh2, $this->countingPolicy());
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $connect = static fn(string $host, ?string $pin): SftpClient => $client
            ->connect($host, expectedFingerprint: $pin, fingerprintAlgorithm: FingerprintAlgorithm::Sha1);
        $connect('example.com', $pin);
        $this->dropSession();
        $this->logins = [];
        $this->atMoment($moment, static fn(): SftpClient => $connect('other.example.com', $otherPin));

        $this->transferWhole($client, 'upload()');

        self::assertSame(['alice@other.example.com:22', ...$loginsAfterTheDrop], $this->logins);
        self::assertSame(['other.example.com:22'], $this->openSessions());
    }

    /**
     * @return iterable<string, array{string, bool}> the host in the `known_hosts` file, and whether the handler's
     *         connect() uses that file and trusts an unknown host, or uses none
     */
    public static function knownHostsOfTwoServers(): iterable
    {
        yield 'the key is another one, the handler has no file' => ['example.com', false];
        yield 'the host is unknown, the handler trusts one like that' => ['third.example.com', true];
    }

    /** The same with the `known_hosts` file: the first server is refused, and gets no login. */
    #[DataProvider('knownHostsOfTwoServers')]
    public function testAConnectToAnotherServerDoesNotSwitchTheKnownHostsCheckOff(string $known, bool $trusts): void
    {
        $knownHosts = $this->fixture->rootDir . '/known_hosts';
        file_put_contents($knownHosts, $known . ' sha1-fpr ' . str_repeat('c', 40) . "\n");
        $this->ssh2->method('fingerprintFlags')->willReturn(1);
        $this->ssh2->method('fingerprint')->willReturnCallback(function (): string {
            $this->moment('the host key is read');

            return str_repeat('a', 40);
        });
        $client = new SftpClient(false, $this->ssh2, $this->countingPolicy());
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $this->atMoment('the host key is read', static fn(): SftpClient => $client->connect(
            'other.example.com',
            knownHostsFile: $trusts ? $knownHosts : null,
            onUnknownHost: $trusts ? UnknownHostPolicy::TrustOnFirstUse : UnknownHostPolicy::Reject,
        ));

        try {
            $client->connect(
                'example.com',
                expectedFingerprint: str_repeat('a', 40),
                fingerprintAlgorithm: FingerprintAlgorithm::Sha1,
                knownHostsFile: $knownHosts,
            );
            self::fail('expected HostKeyVerificationException');
        } catch (HostKeyVerificationException) {
            self::assertSame(['alice@other.example.com:22'], $this->logins);
        }
    }

    /** A close() and a connect() take only the reconnect that was due then, not the one of a later drop. */
    public function testADropAfterACloseAndAConnectIsStillReconnected(): void
    {
        $client = $this->client()->setChunkSize(2);
        $chunk = 0;
        $listener = $this->createStub(ProgressListenerInterface::class);
        $listener->method('progress')->willReturnCallback(function () use ($client, &$chunk): void {
            ++$chunk;
            if ($chunk === 1) {
                $client->close()->connect('example.com');
            }
            if ($chunk === 2) {
                $this->dropSession();
            }
        });

        $this->transferWhole($client, 'upload()', $listener);

        self::assertSame(3, $this->sessions);
    }

    /** Nor do they take the delay of a later retry. */
    public function testARetryAfterACloseAndAConnectStillWaits(): void
    {
        $client = $this->client($this->countingPolicy(delayMs: 60))->setChunkSize(2);
        $failed = 0;
        $reopen = static function () use ($client, &$failed): void {
            $client->close()->connect('example.com');
            // The open stream of the first session fails, the new session is fine.
            FakeSftpStreamWrapper::$readFailures['ssh2.sftp://1/from.txt'] = true;
            $failed = hrtime(true);
        };

        $this->transferWhole($client, 'download()', $this->onFirst('progress', $reopen));

        self::assertGreaterThan(55_000_000, hrtime(true) - $failed);
        self::assertSame(2, $this->sessions);
    }

    public function testASessionOfASignalHandlerThatDropsAtOnceIsReconnected(): void
    {
        $client = $this->clientWithoutASession('upload()', $this->countingPolicy());
        $this->atMoment('question 1', function () use ($client): void {
            $client->close()->connect('example.com');
            $this->dropSession();
        });

        $this->transferWhole($client, 'upload()');

        self::assertSame(3, $this->sessions);
    }

    /** What the call throws is the close(), not the failure of the attempt before it. */
    public function testACloseAfterAnAttemptThatFailedInTheCopyIsAConnectionException(): void
    {
        $client = $this->client()->setChunkSize(2);
        $this->atMoment('question 1', $client->close(...));

        try {
            $this->transferWhole($client, 'upload()', $this->onFirst('progress', $this->dropSession(...)));
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
        }

        self::assertSame(TransferException::class, $this->logger->at('warning')[0]['context']['exception']);
        self::assertSame(1, $this->connects);
    }

    public function testACloseBeforeTheDelayOfThePolicySkipsIt(): void
    {
        $client = $this->clientWithoutASession('upload()', $this->countingPolicy(delayMs: 1500));
        $this->atMoment('question 1', $client->close(...));
        $started = hrtime(true);

        try {
            $this->transferWhole($client, 'upload()');
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertLessThan(1_000_000_000, hrtime(true) - $started);
        }
    }

    /** The hasher's download waits for the server inside the attempt of the upload. */
    public function testACloseWhileAHasherWaitsForTheServerStopsTheUpload(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy)->setRemoteHasher($this->hasherAcrossADrop());
        $this->refusals = 1;
        $this->atMoment('question 2', $client->close(...));

        try {
            $this->transferWhole($client, 'upload()');
            self::fail('expected ConnectionException');
        } catch (ConnectionException $e) {
            self::assertStringContainsString('Call connect() first', $e->getMessage());
        }

        self::assertSame([1, 2], $policy->asked);
        self::assertSame(2, $this->connects);
        self::assertFalse($client->ping());
    }

    public function testACloseWhileUploadDirectoryWaitsForTheServerStopsABestEffortToo(): void
    {
        [, $existing] = $this->plantUpload();
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        $this->refusals = 1;
        $this->atMoment('question 2', $client->close(...));

        $result = $client->uploadDirectory(
            $this->source(),
            '/dst',
            progress: $this->dropAfterFirstFile(),
            bestEffort: true,
        );

        self::assertSame($this->sources($existing), $this->failedPaths($result));
        self::assertSame(array_fill(0, 2, ConnectionException::class), $this->failureClasses($result));
        self::assertSame([1, 2], $policy->asked);
        self::assertSame(2, $this->connects);
        self::assertFalse($client->ping());
    }

    // ─── removeDirectoryTree() ────────────────────────────────────────

    #[DataProvider('dropsInsideTheListing')]
    public function testRemoveDirectoryTreeStopsOnADropInsideAListingAndRemovesNothing(int $readdir): void
    {
        $this->plantTree();
        $this->dropAt('readdir', '/tree', $readdir);
        $client = $this->client();

        try {
            $client->removeDirectoryTree('/tree');
            self::fail('expected an SshException');
        } catch (SshException) {
            self::assertSame(1, $this->sessions);
        }
        foreach (self::FILES as $path => $contents) {
            self::assertSame($contents, $this->fixture->readRemote('/tree/' . $path));
        }
    }

    public function testRemoveDirectoryTreeReportsTheDropAsAConnectionProblem(): void
    {
        $this->plantTree();
        $this->dropAt('lstat', '/tree/a.txt');
        $client = $this->client();

        $this->expectException(ConnectionException::class);
        $client->removeDirectoryTree('/tree');
    }

    public function testDownloadDirectoryBestEffortThrowsWhenTheSessionDroppedBeforeTheCallWithoutARetry(): void
    {
        $this->plantTree();
        $client = $this->client(new NoRetryPolicy());
        $this->dropSession();

        $this->expectException(ConnectionException::class);
        $client->downloadDirectory('/tree', $this->local(), bestEffort: true);
    }

    public function testScpDownloadReconnectsWhenTheSessionDroppedBeforeTheCall(): void
    {
        $this->fixture->writeRemote('/x.txt', 'payload');
        $client = $this->client();
        $this->dropSession();

        $client->scpDownload('/x.txt', $this->fixture->rootDir . '/got.txt');

        self::assertSame('payload', $this->fixture->readRemote('/got.txt'));
        self::assertSame(2, $this->sessions);
    }

    public function testScpDownloadOfAMissingFileOnALiveSessionIsNotAConnectionProblem(): void
    {
        $policy = $this->countingPolicy();
        $client = $this->client($policy);

        try {
            $client->scpDownload('/missing', $this->fixture->rootDir . '/got.txt');
            self::fail('expected TransferException');
        } catch (TransferException $e) {
            self::assertStringContainsString('does not exist', $e->getMessage());
            self::assertSame(1, $this->sessions);
            self::assertSame([], $policy->asked);
        }
    }

    // ─── uploadDirectory(): files that are on the server already ──────

    public function testUploadDirectorySkipKeepsExistingFilesWhenTheSessionDroppedBeforeTheCall(): void
    {
        [$new, $existing] = $this->plantUpload();
        $client = $this->client();
        $this->dropSession();

        $result = $client->uploadDirectory($this->source(), '/dst', onConflict: ConflictPolicy::Skip);

        $this->assertKeptAndSkipped($result, $new, $existing);
    }

    public function testUploadDirectorySkipKeepsExistingFilesWhenTheSessionDropsAtAConflictCheck(): void
    {
        [$new, $existing] = $this->plantUpload();
        $this->dropAt('sftpStat', '/dst/' . $existing[0]);

        $result = $this->client()->uploadDirectory($this->source(), '/dst', onConflict: ConflictPolicy::Skip);

        $this->assertKeptAndSkipped($result, $new, $existing);
    }

    /**
     * The first file is the new one. With chunks of 4 bytes its first
     * progress event comes in the middle of it.
     *
     * @return iterable<string, array{string}>
     */
    public static function dropsAroundTheFirstFile(): iterable
    {
        yield 'inside the first file' => ['progress'];
        yield 'after the first file' => ['completed'];
    }

    #[DataProvider('dropsAroundTheFirstFile')]
    public function testUploadDirectorySkipKeepsExistingFilesWhenTheSessionDropsDuringATransfer(string $event): void
    {
        [$new, $existing] = $this->plantUpload();

        $result = $this->client()->setChunkSize(4)->uploadDirectory(
            $this->source(),
            '/dst',
            progress: $this->onFirst($event, $this->dropSession(...)),
            onConflict: ConflictPolicy::Skip,
        );

        $this->assertKeptAndSkipped($result, $new, $existing);
    }

    public function testUploadDirectoryFailRefusesToOverwriteWhenTheSessionDropsAtAConflictCheck(): void
    {
        [, $existing] = $this->plantUpload();
        $this->dropAt('sftpStat', '/dst/' . $existing[0]);
        $client = $this->client();

        try {
            $client->uploadDirectory($this->source(), '/dst', onConflict: ConflictPolicy::Fail);
            self::fail('expected RemoteFilesystemException');
        } catch (RemoteFilesystemException $e) {
            self::assertStringContainsString('refusing to overwrite', $e->getMessage());
        }
        $this->assertKept($existing);
        self::assertSame(2, $this->sessions);
    }

    #[DataProvider('dropsAroundTheFirstFile')]
    public function testUploadDirectoryBestEffortFailRecordsExactlyTheExistingFiles(string $event): void
    {
        [, $existing] = $this->plantUpload();

        $result = $this->client()->setChunkSize(4)->uploadDirectory(
            $this->source(),
            '/dst',
            progress: $this->onFirst($event, $this->dropSession(...)),
            onConflict: ConflictPolicy::Fail,
            bestEffort: true,
        );

        $this->assertKept($existing);
        self::assertSame($this->sources($existing), $this->failedPaths($result));
        self::assertSame(array_fill(0, 2, RemoteFilesystemException::class), $this->failureClasses($result));
        self::assertSame(1, $result->filesTransferred);
    }

    /**
     * @return iterable<string, array{ConflictPolicy}>
     */
    public static function policiesThatKeep(): iterable
    {
        yield 'Skip' => [ConflictPolicy::Skip];
        yield 'Fail' => [ConflictPolicy::Fail];
    }

    #[DataProvider('policiesThatKeep')]
    public function testUploadDirectorySendsANewFileAgainWhenTheSessionDropsAtItsRename(
        ConflictPolicy $onConflict,
    ): void {
        $this->fixture->writeRemote('/src/a.txt', 'payload');
        $this->dropAtTheFirstRename();

        $result = $this->client()->uploadDirectory($this->source(), '/dst', onConflict: $onConflict);

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame([], $result->skipped);
        self::assertSame(1, $result->filesTransferred);
    }

    /** With atomic uploads off the retry finds the half-written file of the first attempt. */
    #[DataProvider('policiesThatKeep')]
    public function testUploadDirectoryFinishesItsOwnHalfWrittenFileAfterADrop(ConflictPolicy $onConflict): void
    {
        $this->fixture->writeRemote('/src/a.txt', 'payload');
        $client = $this->client()->disableAtomicUploads()->setChunkSize(4);

        $result = $client->uploadDirectory(
            $this->source(),
            '/dst',
            progress: $this->onFirst('progress', $this->dropSession(...)),
            onConflict: $onConflict,
        );

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame([], $result->skipped);
        self::assertSame(1, $result->filesTransferred);
        self::assertSame(2, $this->sessions);
    }

    #[DataProvider('policiesThatKeep')]
    public function testUploadDirectoryThrowsAndKeepsExistingFilesWithoutARetry(ConflictPolicy $onConflict): void
    {
        [, $existing] = $this->plantUpload();
        $this->dropAt('sftpStat', '/dst/' . $existing[0]);
        $client = $this->client(new NoRetryPolicy());

        try {
            $client->uploadDirectory($this->source(), '/dst', onConflict: $onConflict);
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            $this->assertKept($existing);
            self::assertSame(1, $this->sessions);
        }
    }

    #[DataProvider('policiesThatKeep')]
    public function testUploadDirectoryBestEffortListsEveryRemainingEntryWithoutARetry(ConflictPolicy $onConflict): void
    {
        [, $existing] = $this->plantUpload();

        $result = $this->client(new NoRetryPolicy())->uploadDirectory(
            $this->source(),
            '/dst',
            progress: $this->dropAfterFirstFile(),
            onConflict: $onConflict,
            bestEffort: true,
        );

        $this->assertKept($existing);
        self::assertSame($this->sources($existing), $this->failedPaths($result));
        self::assertSame(array_fill(0, 2, ConnectionException::class), $this->failureClasses($result));
        self::assertSame([], $result->skipped);
        self::assertSame(1, $result->filesTransferred);
    }

    public function testUploadDirectoryKeepsExistingFilesWithAtomicUploadsOff(): void
    {
        [$new, $existing] = $this->plantUpload();
        $client = $this->client()->disableAtomicUploads();
        $this->dropSession();

        $result = $client->uploadDirectory(
            $this->source(),
            '/dst',
            createRemoteDir: false,
            onConflict: ConflictPolicy::Skip,
        );

        $this->assertKeptAndSkipped($result, $new, $existing);
    }

    #[DataProvider('rootStatAnswers')]
    public function testUploadDirectorySkipSendsMissingFilesOfALiveServerWithoutAReconnect(bool $denied): void
    {
        $this->fixture->writeRemote('/src/a.txt', 'a');
        $this->fixture->writeRemote('/src/sub/b.txt', 'bb');
        $this->serverDeniesRootStat = $denied;
        $policy = $this->countingPolicy();

        $result = $this->client($policy)->uploadDirectory($this->source(), '/dst', onConflict: ConflictPolicy::Skip);

        self::assertSame('a', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame('bb', $this->fixture->readRemote('/dst/sub/b.txt'));
        self::assertSame(2, $result->filesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame(1, $this->sessions);
        self::assertSame([], $policy->asked);
    }

    // ─── uploadDirectory(): directories ───────────────────────────────

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function dropsAtADirectory(): iterable
    {
        foreach (['a subdirectory' => '/dst/sub', '$remoteDir' => '/dst'] as $what => $path) {
            yield $what . ', at its stat' => [$path, 'sftpStat'];
            yield $what . ', at its mkdir' => [$path, 'sftpMkdir'];
            yield $what . ', after a mkdir whose answer is lost' => [$path, 'sftpMkdirAnswer'];
        }
    }

    #[DataProvider('dropsAtADirectory')]
    public function testUploadDirectoryCreatesADirectoryAcrossADroppedSession(string $path, string $call): void
    {
        $this->fixture->writeRemote('/src/sub/a.txt', 'a');
        $this->fixture->writeRemote('/src/sub/nested/b.txt', 'bb');
        if ($path !== '/dst') {
            mkdir($this->fixture->rootDir . '/dst');
        }
        $this->dropAt($call, $path);

        $result = $this->client()->uploadDirectory($this->source(), '/dst');

        self::assertSame('a', $this->fixture->readRemote('/dst/sub/a.txt'));
        self::assertSame('bb', $this->fixture->readRemote('/dst/sub/nested/b.txt'));
        self::assertSame(2, $result->filesTransferred);
        self::assertSame(2, $this->sessions);
    }

    public function testUploadDirectoryBestEffortThrowsWhenTheRemoteDirCannotBeCheckedWithoutARetry(): void
    {
        $this->fixture->writeRemote('/src/a.txt', 'a');
        $client = $this->client(new NoRetryPolicy());
        $this->dropSession();

        $this->expectException(ConnectionException::class);
        $client->uploadDirectory($this->source(), '/dst', bestEffort: true);
    }

    /**
     * @return iterable<string, array{ConflictPolicy}>
     */
    public static function policiesThatSend(): iterable
    {
        yield 'Overwrite' => [ConflictPolicy::Overwrite];
        yield 'Skip' => [ConflictPolicy::Skip];
    }

    #[DataProvider('policiesThatSend')]
    public function testUploadDirectoryBestEffortStopsAskingThePolicyWhenTheServerStaysGone(
        ConflictPolicy $onConflict,
    ): void {
        [, $existing] = $this->plantUpload();
        $policy = $this->countingPolicy();

        $result = $this->client($policy)->uploadDirectory(
            $this->source(),
            '/dst',
            progress: $this->dropAfterFirstFile(serverIsGone: true),
            onConflict: $onConflict,
            bestEffort: true,
        );

        self::assertSame($this->sources($existing), $this->failedPaths($result));
        self::assertSame(array_fill(0, 2, ConnectionException::class), $this->failureClasses($result));
        // The first of them uses the policy up. The other has no session
        // and must not wait for the policy again.
        self::assertSame([1, 2, 3, 4, 5, 6], $policy->asked);
    }

    public function testUploadDirectoryBestEffortUsesThePolicyUpOnceForAllDirectoriesWhenTheServerStaysGone(): void
    {
        foreach (['one', 'two', 'three'] as $name) {
            mkdir($this->source() . '/' . $name, recursive: true);
        }
        mkdir($this->fixture->rootDir . '/dst');
        $policy = $this->countingPolicy();
        $client = $this->client($policy);
        $this->dropSession();
        $this->serverIsGone = true;

        $result = $client->uploadDirectory($this->source(), '/dst', createRemoteDir: false, bestEffort: true);

        self::assertSame(array_fill(0, 3, ConnectionException::class), $this->failureClasses($result));
        self::assertSame([1, 2, 3, 4, 5, 6], $policy->asked);
    }

    public function testUploadDirectorySendsTheFilesWhenALiveServerCanNeitherStatNorCreateTheRemoteDir(): void
    {
        $this->fixture->writeRemote('/src/a.txt', 'a');
        mkdir($this->fixture->rootDir . '/dst');
        // The stat says nothing, and the mkdir is refused: it exists.
        $this->unstatable['/dst'] = true;
        $policy = $this->countingPolicy();

        $result = $this->client($policy)->uploadDirectory($this->source(), '/dst');

        self::assertSame('a', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame(1, $result->filesTransferred);
        self::assertSame(1, $this->sessions);
        self::assertSame([], $policy->asked);
    }

    public function testUploadDirectoryRefusedSubdirectoryOfALiveServerIsNotAConnectionProblem(): void
    {
        $this->fixture->writeRemote('/src/sub/a.txt', 'a');
        mkdir($this->fixture->rootDir . '/dst/sub', recursive: true);
        $this->unstatable['/dst/sub'] = true;
        $client = $this->client();

        try {
            $client->uploadDirectory($this->source(), '/dst');
            self::fail('expected RemoteFilesystemException');
        } catch (RemoteFilesystemException $e) {
            self::assertStringContainsString('unable to create remote directory /dst/sub', $e->getMessage());
            self::assertSame(1, $this->sessions);
        }
    }

    #[DataProvider('dropsAroundTheFirstFile')]
    public function testUploadDirectoryOverwriteReportsADropAtAFileAsATransferProblemWithoutARetry(string $event): void
    {
        $this->plantUpload();
        $client = $this->client(new NoRetryPolicy())->setChunkSize(4);

        $this->expectException(TransferException::class);
        $client->uploadDirectory($this->source(), '/dst', progress: $this->onFirst($event, $this->dropSession(...)));
    }

    public function testUploadDirectoryThrowsOnAClientThatNeverConnected(): void
    {
        mkdir($this->source());
        $policy = $this->countingPolicy();
        $client = new SftpClient(ssh2: $this->ssh2, retryPolicy: $policy);

        try {
            // Nothing to send and no $remoteDir to create: only the check at
            // the top can notice.
            $client->uploadDirectory($this->source(), '/dst', createRemoteDir: false, bestEffort: true);
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
            self::assertSame([], $policy->asked);
        }
    }

    // ─── uploads: the partial of a dropped session (#85) ──────────────

    /**
     * The four calls that send through a partial of their own.
     *
     * @return iterable<string, array{string, ?ConflictPolicy}>
     */
    public static function uploadsThroughAPartial(): iterable
    {
        yield 'upload()' => ['upload', null];
        yield 'uploadStream()' => ['uploadStream', null];
        yield 'uploadDirectory() with Overwrite' => ['uploadDirectory', ConflictPolicy::Overwrite];
        yield 'uploadDirectory() with Skip' => ['uploadDirectory', ConflictPolicy::Skip];
    }

    /**
     * @return iterable<string, array{string, ?ConflictPolicy, int}>
     */
    public static function uploadsCutInTheCopy(): iterable
    {
        foreach (self::uploadsThroughAPartial() as $call => [$method, $onConflict]) {
            yield $call . ', cut once' => [$method, $onConflict, 1];
            yield $call . ', cut in two attempts' => [$method, $onConflict, 2];
        }
    }

    #[DataProvider('uploadsCutInTheCopy')]
    public function testACutUploadArrivesAndLeavesNoPartial(
        string $method,
        ?ConflictPolicy $onConflict,
        int $cuts,
    ): void {
        $this->plantPayload();

        $this->send($this->client()->setChunkSize(4), $method, $onConflict, $this->dropInTheCopy($cuts));

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame([], $this->hidden());
        self::assertSame([], $this->cleanupWarnings());
        self::assertSame($cuts + 1, $this->sessions);
    }

    /** A partial is deleted before the next attempt sends: on a full quota it takes the space that one needs. */
    #[DataProvider('uploadsCutInTheCopy')]
    public function testThePartialIsDeletedBeforeTheNextAttemptSends(
        string $method,
        ?ConflictPolicy $onConflict,
        int $cuts,
    ): void {
        $this->plantPayload();
        $progress = $this->dropInTheCopy($cuts);

        $this->send($this->client()->setChunkSize(4), $method, $onConflict, $progress);

        self::assertSame(array_fill(0, $cuts + 1, []), $progress->hiddenAtStarted);
    }

    #[DataProvider('uploadsThroughAPartial')]
    public function testAPartialIsStillDeletedWhenTheSessionDropsAtItsDelete(
        string $method,
        ?ConflictPolicy $onConflict,
    ): void {
        $this->plantPayload();
        // The first delete is asked of the session the copy lost, the second
        // of the new one.
        $this->dropAtCall('sftpUnlink', 2);

        $this->send($this->client()->setChunkSize(4), $method, $onConflict, $this->dropInTheCopy());

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame([], $this->hidden());
        self::assertSame([], $this->cleanupWarnings());
        self::assertSame(3, $this->sessions);
    }

    #[DataProvider('uploadsThroughAPartial')]
    public function testAPartialWhoseOpenAnswerWasLostIsDeleted(string $method, ?ConflictPolicy $onConflict): void
    {
        $this->plantPayload();
        $this->dropAtCall('openAnswer');

        $this->send($this->client(), $method, $onConflict);

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame([], $this->hidden());
        self::assertSame([], $this->cleanupWarnings());
    }

    #[DataProvider('uploadsThroughAPartial')]
    public function testARenameWhoseAnswerWasLostIsNoCleanupFailure(string $method, ?ConflictPolicy $onConflict): void
    {
        $this->plantPayload();
        $this->dropAtCall('sftpRenameAnswer');

        $this->send($this->client(), $method, $onConflict);

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame([], $this->hidden());
        self::assertSame([], $this->cleanupWarnings());
        self::assertSame(2, $this->sessions);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function uploadsIntoAMissingDirectory(): iterable
    {
        yield 'upload()' => ['upload'];
        yield 'uploadStream()' => ['uploadStream'];
    }

    /** ext-ssh2 answers the delete of a file that is not there as it answers a refused one. */
    #[DataProvider('uploadsIntoAMissingDirectory')]
    public function testAPartialThatWasNeverCreatedIsNoCleanupFailure(string $method): void
    {
        $this->plantPayload();

        try {
            $this->send($this->client(), $method, target: '/missing/a.txt');
            self::fail('expected TransferException');
        } catch (TransferException) {
            self::assertSame([], $this->cleanupWarnings());
        }
    }

    public function testARefusedDeleteAfterARefusedRenameIsLoggedOnce(): void
    {
        $this->plantPayload();
        mkdir($this->fixture->rootDir . '/dst/a.txt');
        $this->serverRefusesDeletes = true;

        try {
            $this->send($this->client(), 'upload');
            self::fail('expected TransferException');
        } catch (TransferException $e) {
            self::assertStringContainsString('not a regular file', $e->getMessage());
        }
        $this->assertOnePartialLeftAndLogged('the server refused to delete it');
    }

    #[DataProvider('uploadsThroughAPartial')]
    public function testADeleteTheNewSessionRefusesIsLoggedAndTheUploadStillArrives(
        string $method,
        ?ConflictPolicy $onConflict,
    ): void {
        $this->plantPayload();
        $this->serverRefusesDeletes = true;

        $this->send($this->client()->setChunkSize(4), $method, $onConflict, $this->dropInTheCopy());

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        $this->assertOnePartialLeftAndLogged('the server refused to delete it');
    }

    /**
     * @return iterable<string, array{string, ?ConflictPolicy, string, class-string<SshException>}>
     */
    public static function uploadsNoAttemptFollows(): iterable
    {
        foreach (self::uploadsThroughAPartial() as $call => [$method, $onConflict]) {
            yield $call . ', the server stays gone' => [$method, $onConflict, 'gone', ConnectionException::class];
            yield $call . ' without a retry' => [$method, $onConflict, 'no retry', TransferException::class];
            yield $call . ', a drop at every attempt' => [$method, $onConflict, 'every', TransferException::class];
        }
        yield 'uploadStream() from a pipe' => ['uploadStream', null, 'pipe', TransferException::class];
    }

    /** @param class-string<SshException> $exception */
    #[DataProvider('uploadsNoAttemptFollows')]
    public function testAPartialNoAttemptCanDeleteIsLogged(
        string $method,
        ?ConflictPolicy $onConflict,
        string $case,
        string $exception,
    ): void {
        $this->plantPayload();
        $client = $this->client($case === 'no retry' ? new NoRetryPolicy() : null)->setChunkSize(4);
        $progress = $this->dropInTheCopy($case === 'every' ? 99 : 1, serverIsGone: $case === 'gone');

        try {
            $this->send($client, $method, $onConflict, $progress, fromPipe: $case === 'pipe');
            self::fail('expected ' . $exception);
        } catch (SshException $e) {
            self::assertInstanceOf($exception, $e);
        }
        $this->assertOnePartialLeftAndLogged('the session dropped before it was deleted');
    }

    public function testAFileThatAppearedDuringASkipUploadIsKeptAndThePartialLogged(): void
    {
        $this->plantPayload();
        $this->dropAtCall('sftpUnlink');
        $appears = fn() => $this->fixture->writeRemote('/dst/a.txt', 'SERVER');

        $result = $this->client()->uploadDirectory(
            $this->source(),
            '/dst',
            progress: $this->onFirst('progress', $appears),
            onConflict: ConflictPolicy::Skip,
        );

        self::assertSame([$this->source() . '/a.txt'], $result->skipped);
        self::assertSame('SERVER', $this->fixture->readRemote('/dst/a.txt'));
        $this->assertOnePartialLeftAndLogged('the session dropped before it was deleted');
    }

    public function testAResumePartialThatFailedItsChecksumAndCouldNotBeDeletedIsLogged(): void
    {
        $this->plantPayload();
        $this->dropAtCall('sftpUnlink');
        $hasher = $this->createStub(RemoteHasherInterface::class);
        $hasher->method('algorithm')->willReturn('sha256');
        $hasher->method('hash')->willReturn(str_repeat('0', 64));
        $client = $this->client()->setRemoteHasher($hasher);

        try {
            $client->resumeUpload($this->source() . '/a.txt', '/dst/a.txt');
            self::fail('expected a checksum mismatch');
        } catch (TransferException $e) {
            self::assertStringStartsWith('Checksum mismatch', $e->getMessage());
        }
        self::assertSame(['/dst/.a.txt.resume'], $this->hidden());
        $this->assertOnePartialLeftAndLogged('the session dropped before it was deleted');
    }

    /** The hasher's download() finds no server: the client is left without a session. */
    public function testAHasherThatLosesTheSessionKeepsItsOwnExceptionAndThePartialIsLogged(): void
    {
        $this->plantPayload();
        $hasher = $this->createStub(RemoteHasherInterface::class);
        $hasher->method('algorithm')->willReturn('sha256');
        $hasher->method('hash')->willReturnCallback(function (SftpClient $client): never {
            $this->dropSession();
            $this->serverIsGone = true;

            try {
                $client->download('/src/a.txt', $this->fixture->rootDir . '/got.txt');
            } catch (ConnectionException) {
                throw new \LogicException('the hasher gave up');
            }
            self::fail('the download should not have worked');
        });
        $client = $this->client()->setRemoteHasher($hasher);

        try {
            $this->send($client, 'upload');
            self::fail('expected the hasher\'s exception');
        } catch (\LogicException $e) {
            self::assertSame('the hasher gave up', $e->getMessage());
        }
        $left = $this->hidden();
        self::assertCount(1, $left);
        self::assertSame($left, array_column($this->cleanupWarnings(), 0));
    }

    public function testALaterCallNeitherDeletesNorLogsAPartialAnEarlierOneLeft(): void
    {
        $this->plantPayload();
        $client = $this->client()->setChunkSize(4);

        try {
            $this->send($client, 'upload', progress: $this->dropInTheCopy(serverIsGone: true));
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
        }
        $left = $this->hidden();
        $warnings = $this->cleanupWarnings();
        self::assertCount(1, $warnings);
        $this->serverIsGone = false;

        $this->send($client->connect('example.com'), 'upload');

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame($left, $this->hidden());
        self::assertSame($warnings, $this->cleanupWarnings());
    }

    public function testADeleteThatThrowsIsLoggedWithItsMessage(): void
    {
        $this->plantPayload();
        mkdir($this->fixture->rootDir . '/dst/a.txt');
        $this->deleteThrows = new \RuntimeException('the adapter broke');

        try {
            $this->send($this->client(), 'upload');
            self::fail('expected TransferException');
        } catch (TransferException $e) {
            self::assertStringContainsString('not a regular file', $e->getMessage());
        }
        $this->assertOnePartialLeftAndLogged('the adapter broke');
    }

    // ─── a drop while an existing file is replaced (#106) ─────────────

    /**
     * Each drop after the first rename: the request it comes at, then what
     * the destination and the backup hold after it. false is no file.
     *
     * @return iterable<string, array{string, string, int, string|false, string|false}>
     */
    public static function dropsInAReplace(): iterable
    {
        $drops = [
            'second rename, before the request' => ['sftpRename', 2, 'old', false],
            'second rename, answer lost' => ['sftpRenameAnswer', 2, false, 'old'],
            'third rename, before the request' => ['sftpRename', 3, false, 'old'],
            'third rename, answer lost' => ['sftpRenameAnswer', 3, 'payload', 'old'],
            'moving it back, before the request' => ['sftpRename', 4, false, 'old'],
            'moving it back, answer lost' => ['sftpRenameAnswer', 4, 'old', false],
        ];
        foreach (['upload', 'uploadStream', 'resumeUpload', 'uploadDirectory'] as $method) {
            foreach ($drops as $drop => $row) {
                yield $method . '(), ' . $drop => [$method, ...$row];
            }
        }
    }

    #[DataProvider('dropsInAReplace')]
    public function testADropInAReplaceSaysWhereTheOldFileCanBe(
        string $method,
        string $request,
        int $nth,
        string|false $atTheDestination,
        string|false $inTheBackup,
    ): void {
        $this->plantFileToReplace();
        $this->dropInAReplace($request, $nth);
        $policy = $this->countingPolicy();
        $client = $this->client($policy);

        try {
            $this->send($client, $method);
            self::fail('expected TransferException');
        } catch (TransferException $e) {
            $message = $e->getMessage();
        }

        [[$partial], [, $backup]] = $this->renames;
        self::assertSame(
            'Could not move the upload into place at /dst/a.txt: rename of partial ' . $partial . ' failed'
            . '; the session dropped while the existing file was being replaced. If ' . $backup . ' exists'
            . ' it is the original, and a file at /dst/a.txt is the new one; otherwise the original is at /dst/a.txt',
            $message,
        );
        self::assertSame($atTheDestination, $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame($inTheBackup, $this->fixture->readRemote($backup));
        self::assertSame([], $policy->asked);
        self::assertSame(1, $this->sessions);
    }

    public function testUploadDirectoryBestEffortNamesTheBackupInItsFailure(): void
    {
        $this->plantFileToReplace();
        $this->dropAtCall('sftpRenameAnswer', 2);

        $result = $this->client()->uploadDirectory($this->source(), '/dst', bestEffort: true);

        self::assertCount(1, $result->failures);
        self::assertStringContainsString($this->renames[1][1], $result->failures[0]->reason);
    }

    public function testADropAtTheDeleteOfTheBackupIsSaidInTheWarning(): void
    {
        $this->plantFileToReplace();
        $this->dropAtCall('sftpUnlink');

        $this->send($this->client(), 'upload');

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame(
            [['SFTP backup cleanup failed', $this->renames[1][1], 'the session dropped before the server answered']],
            array_map(
                static fn(array $r): array => [$r['message'], $r['context']['backup'], $r['context']['reason']],
                $this->logger->at('warning'),
            ),
        );
    }

    public function testAReplaceThatWorksDoesNotAskWhetherTheServerAnswers(): void
    {
        $this->plantFileToReplace();
        $client = $this->client();
        $asked = 0;
        FakeSftpStreamWrapper::$beforeCall = static function (string $made) use (&$asked): void {
            $asked += $made === 'sftpRealpath' ? 1 : 0;
        };

        $this->send($client, 'upload');

        self::assertSame('payload', $this->fixture->readRemote('/dst/a.txt'));
        self::assertSame(0, $asked);
    }

    /** {@see plantPayload()}, with a file at the destination. */
    private function plantFileToReplace(): void
    {
        $this->plantPayload();
        $this->fixture->writeRemote('/dst/a.txt', 'old');
    }

    /**
     * Ends the session at the `$nth` `$request`. A fourth rename, the one
     * that moves the old file back, follows only a refused third one: for it
     * another file is at the destination during the third.
     */
    private function dropInAReplace(string $request, int $nth): void
    {
        $seen = [];
        FakeSftpStreamWrapper::$beforeCall = function (string $made) use ($request, $nth, &$seen): void {
            $seen[$made] = ($seen[$made] ?? 0) + 1;
            if ($nth === 4 && $made === 'sftpRename' && $seen[$made] === 3) {
                $this->fixture->writeRemote('/dst/a.txt', 'another file');
            }
            if ($nth === 4 && $made === 'sftpRename' && $seen[$made] === 4) {
                unlink($this->fixture->rootDir . '/dst/a.txt');
            }
            if ($made === $request && $seen[$made] === $nth) {
                $this->dropSession();
            }
        };
    }

    // ─── the fake server ──────────────────────────────────────────────

    private function client(?RetryPolicyInterface $policy = null): SftpClient
    {
        $client = new SftpClient(false, $this->ssh2, $policy ?? $this->countingPolicy());
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $client->setLogger($this->logger);

        return $client->connect('example.com');
    }

    private function dropSession(): void
    {
        FakeSftpStreamWrapper::$deadHandles[$this->sessions] = true;
    }

    /**
     * A client for {@see transferWhole()} that has to open a session: its
     * own has dropped, or it never had one when `$call` is `connect()`.
     * One connect is refused when `$moment` needs that.
     */
    private function clientWithoutASession(string $call, RetryPolicyInterface $policy, string $moment = ''): SftpClient
    {
        if ($call === 'connect()') {
            $client = new SftpClient(false, $this->ssh2, $policy);
            $client->setCredentials(Credentials::withPassword('alice', 'secret'));
            $client->setLogger($this->logger);
        } else {
            $client = $this->client($policy);
            $this->dropSession();
        }
        if ($moment === 'connect() is refused' || ($call === 'connect()' && $moment === 'question 1')) {
            $this->refusals = 1;
        }

        return $client;
    }

    /**
     * Runs `$handler` once, at the first `$moment` from now on: `question N`
     * to {@see countingPolicy()}, the message of a log record, or a name the
     * fake server gives to {@see moment()}. A signal that came during the
     * call before finds the client there.
     */
    private function atMoment(string $moment, \Closure $handler): void
    {
        $this->signal = [$moment, $handler];
    }

    private function moment(string $moment): void
    {
        [$at, $handler] = $this->signal ?? ['', null];
        if ($handler !== null && $at === $moment) {
            $this->signal = null;
            $handler();
        }
    }

    /**
     * @return list<string> `host:port` of every session that is open on a server, the client's own too
     */
    private function openSessions(): array
    {
        $open = array_filter(
            $this->transports,
            static fn(object $s): bool => ! isset($s->id, FakeSftpStreamWrapper::$deadHandles[$s->id]),
        );

        return array_values(array_map(static fn(object $s): string => $s->address, $open));
    }

    /**
     * A RedownloadRemoteHasher that finds the session dropped when it is
     * first asked. It answers `$answer` in place of the digest when set.
     */
    private function hasherAcrossADrop(?string $answer = null): RemoteHasherInterface
    {
        return new class ($this->dropSession(...), $answer) implements RemoteHasherInterface {
            private bool $dropped = false;

            public function __construct(private readonly \Closure $drop, private readonly ?string $answer) {}

            public function algorithm(): string
            {
                return 'sha256';
            }

            public function hash(SftpClient $client, string $remotePath): string
            {
                if (! $this->dropped) {
                    $this->dropped = true;
                    ($this->drop)();
                }
                $digest = (new RedownloadRemoteHasher())->hash($client, $remotePath);

                return $this->answer ?? $digest;
            }
        };
    }

    /** Ends the session right before the `$nth` `$call` for `$path`; that call fails already. */
    private function dropAt(string $call, string $path, int $nth = 1): void
    {
        $seen = 0;
        FakeSftpStreamWrapper::$beforeCall = function (string $made, string $uri) use ($call, $path, $nth, &$seen): void {
            if ($made === $call && parse_url($uri, PHP_URL_PATH) === $path && ++$seen === $nth) {
                $this->dropSession();
            }
        };
    }

    /**
     * Runs `$handler` right before the `$nth` `$call`. PHP runs a signal
     * handler between two steps of the client, so this is where one lands
     * whose signal came during the request before.
     *
     * @return object{endedInside: array<int, int>|null, namesAfter: int, deletedOver: list<string>}
     */
    private function signalAt(string $call, int $nth, \Closure $handler): object
    {
        $signal = new class {
            /** @var array<int, int>|null {@see DeadSessionTest::$ended} when the handler was done */
            public ?array $endedInside = null;

            /** How many names were asked for after the handler. */
            public int $namesAfter = 0;

            /** @var list<string> the id of the session each delete went over */
            public array $deletedOver = [];
        };
        $seen = 0;
        FakeSftpStreamWrapper::$beforeCall = function (string $made, string $uri) use ($call, $nth, $handler, $signal, &$seen): void {
            if ($made === 'readdir' && $signal->endedInside !== null) {
                ++$signal->namesAfter;
            }
            if ($made === 'sftpUnlink' || $made === 'sftpRmdir') {
                $signal->deletedOver[] = (string) parse_url($uri, PHP_URL_HOST);
            }
            if ($made === $call && ++$seen === $nth) {
                $handler();
                $signal->endedInside = $this->ended;
            }
        };

        return $signal;
    }

    /** For a partial whose name is random: {@see dropAt()} needs the path. */
    private function dropAtTheFirstRename(): void
    {
        $seen = false;
        FakeSftpStreamWrapper::$beforeCall = function (string $made) use (&$seen): void {
            if ($made === 'sftpRename' && ! $seen) {
                $seen = true;
                $this->dropSession();
            }
        };
    }

    /** Ends the session right before the `$nth` `$call`, whatever its path: a partial's name is random. */
    private function dropAtCall(string $call, int $nth = 1): void
    {
        $seen = 0;
        FakeSftpStreamWrapper::$beforeCall = function (string $made) use ($call, $nth, &$seen): void {
            if ($made === $call && ++$seen === $nth) {
                $this->dropSession();
            }
        };
    }

    /**
     * Ends the session after the first chunk of each of the first `$cuts`
     * attempts, and records what is hidden in /dst at each `started` event.
     *
     * @return ProgressListenerInterface&object{hiddenAtStarted: list<list<string>>}
     */
    private function dropInTheCopy(int $cuts = 1, bool $serverIsGone = false): ProgressListenerInterface
    {
        $drop = function () use ($serverIsGone): void {
            $this->dropSession();
            $this->serverIsGone = $serverIsGone;
        };

        return new class ($cuts, $drop, $this->hidden(...)) implements ProgressListenerInterface {
            /** @var list<list<string>> */
            public array $hiddenAtStarted = [];

            private bool $firstChunk = false;

            public function __construct(
                private int $cuts,
                private readonly \Closure $drop,
                private readonly \Closure $hidden,
            ) {}

            public function started(string $operation, ?int $totalBytes): void
            {
                $this->hiddenAtStarted[] = ($this->hidden)();
                $this->firstChunk = true;
            }

            public function progress(int $bytesDone): void
            {
                if ($this->firstChunk && $this->cuts > 0) {
                    --$this->cuts;
                    ($this->drop)();
                }
                $this->firstChunk = false;
            }

            public function completed(int $bytesDone): void {}

            public function failed(\Throwable $e): void {}
        };
    }

    /** `payload` in /src/a.txt, and an empty /dst to send it to. */
    private function plantPayload(): void
    {
        $this->fixture->writeRemote('/src/a.txt', 'payload');
        mkdir($this->fixture->rootDir . '/dst');
    }

    /** Sends /src/a.txt to `$target`; `uploadDirectory()` sends /src to /dst. */
    private function send(
        SftpClient $client,
        string $method,
        ?ConflictPolicy $onConflict = null,
        ?ProgressListenerInterface $progress = null,
        string $target = '/dst/a.txt',
        bool $fromPipe = false,
    ): void {
        $source = $this->source() . '/a.txt';
        if ($method === 'uploadDirectory') {
            $client->uploadDirectory(
                $this->source(),
                '/dst',
                progress: $progress,
                onConflict: $onConflict ?? ConflictPolicy::Overwrite,
            );

            return;
        }
        if ($method === 'upload') {
            $client->upload($source, $target, $progress);

            return;
        }
        if ($method === 'resumeUpload') {
            $client->resumeUpload($source, $target, progress: $progress);

            return;
        }
        $stream = $fromPipe ? popen('printf payload', 'r') : fopen($source, 'rb');
        self::assertNotFalse($stream);

        try {
            $client->uploadStream($stream, $target, progress: $progress);
        } finally {
            $fromPipe ? pclose($stream) : fclose($stream);
        }
    }

    /**
     * @return list<string> the hidden entries of /dst, as remote paths
     */
    private function hidden(): array
    {
        $names = scandir($this->fixture->rootDir . '/dst');
        self::assertNotFalse($names);
        $hidden = [];
        foreach ($names as $name) {
            if ($name !== '.' && $name !== '..' && str_starts_with($name, '.')) {
                $hidden[] = '/dst/' . $name;
            }
        }

        return $hidden;
    }

    /**
     * @return list<array{mixed, mixed}> the partial and the reason of each cleanup warning
     */
    private function cleanupWarnings(): array
    {
        $warnings = [];
        foreach ($this->logger->at('warning') as $record) {
            if ($record['message'] === 'SFTP partial cleanup failed') {
                $warnings[] = [$record['context']['partial'], $record['context']['reason']];
            }
        }

        return $warnings;
    }

    private function assertOnePartialLeftAndLogged(string $reason): void
    {
        $left = $this->hidden();
        self::assertCount(1, $left);
        self::assertSame([[$left[0], $reason]], $this->cleanupWarnings());
    }

    /** Sends `payload` to /x.txt, which holds `old` when `$exists`. */
    private function sendWithADropAtTheRename(SftpClient $client, string $method, bool $exists): void
    {
        $source = $this->fixture->rootDir . '/source.txt';
        $this->fixture->writeRemote('/source.txt', 'payload');
        if ($exists) {
            $this->fixture->writeRemote('/x.txt', 'old');
        }
        $this->dropAtTheFirstRename();

        if ($method !== 'uploadStream') {
            $client->$method($source, '/x.txt');

            return;
        }
        $stream = fopen($source, 'rb');
        self::assertNotFalse($stream);

        try {
            $client->uploadStream($stream, '/x.txt');
        } finally {
            fclose($stream);
        }
    }

    private function dropAfterFirstFile(bool $serverIsGone = false): ProgressListenerInterface
    {
        return $this->onFirst('completed', function () use ($serverIsGone): void {
            $this->dropSession();
            $this->serverIsGone = $serverIsGone;
        });
    }

    /** A listener that runs `$then` at the first `started`, `progress` or `completed` event of the call. */
    private function onFirst(string $event, \Closure $then): ProgressListenerInterface
    {
        return new class ($event, $then) implements ProgressListenerInterface {
            public function __construct(private readonly string $event, private ?\Closure $then) {}

            public function started(string $operation, ?int $totalBytes): void
            {
                $this->run('started');
            }

            public function progress(int $bytesDone): void
            {
                $this->run('progress');
            }

            public function completed(int $bytesDone): void
            {
                $this->run('completed');
            }

            public function failed(\Throwable $e): void {}

            private function run(string $event): void
            {
                $then = $this->then;
                if ($event === $this->event && $then !== null) {
                    $this->then = null;
                    $then();
                }
            }
        };
    }

    /**
     * Runs a call of {@see retriedCalls()} and checks that all of it
     * arrived, or connects. The fake server shares its root with the local
     * side, so one pair of paths serves both directions. `walk()`, the two
     * SCP calls and `connect()` take no listener.
     */
    private function transferWhole(
        SftpClient $client,
        string $call,
        ?ProgressListenerInterface $progress = null,
    ): void {
        switch ($call) {
            case 'connect()':
                $client->connect('example.com');

                return;
            case 'walk()':
                $this->plantTree();
                self::assertSame($this->wholeTree(), $this->entries($client->walk('/tree')));

                return;
            case 'downloadDirectory()':
                $this->plantTree();
                $this->assertTreeArrived($client->downloadDirectory('/tree', $this->local(), $progress));

                return;
            case 'uploadDirectory()':
                [$new, $existing] = $this->plantUpload();
                $result = $client->uploadDirectory($this->source(), '/dst', progress: $progress);
                self::assertSame(3, $result->filesTransferred);
                foreach ([$new, ...$existing] as $name) {
                    self::assertSame('LOCAL ' . $name, $this->fixture->readRemote('/dst/' . $name));
                }

                return;
            case 'uploadDirectory() with Skip':
                [$new, $existing] = $this->plantUpload();
                $result = $client->uploadDirectory($this->source(), '/dst', onConflict: ConflictPolicy::Skip);
                $this->assertKeptAndSkipped($result, $new, $existing);

                return;
        }

        $this->fixture->writeRemote('/from.txt', 'payload');
        if ($call === 'resumeUpload()') {
            $this->fixture->writeRemote('/.to.txt.resume', 'pay');
        }
        if ($call === 'resumeDownload()') {
            $this->fixture->writeRemote('/to.txt', 'pay');
        }
        [$from, $to] = [$this->fixture->rootDir . '/from.txt', $this->fixture->rootDir . '/to.txt'];
        match ($call) {
            'upload()' => $client->upload($from, '/to.txt', $progress),
            'uploadStream()' => $client->uploadStream(fopen($from, 'rb'), '/to.txt', progress: $progress),
            'resumeUpload()' => $client->resumeUpload($from, '/to.txt', progress: $progress),
            'scpUpload()' => $client->scpUpload($from, '/to.txt'),
            'download()' => $client->download('/from.txt', $to, $progress),
            'downloadStream()' => $client->downloadStream('/from.txt', fopen($to, 'wb'), $progress),
            'resumeDownload()' => $client->resumeDownload('/from.txt', $to, progress: $progress),
            'scpDownload()' => $client->scpDownload('/from.txt', $to),
        };
        self::assertSame('payload', $this->fixture->readRemote('/to.txt'));
    }

    /**
     * @return list<string|false> what the files at the root hold that a transfer of /from.txt wrote, a partial too
     */
    private function written(): array
    {
        $names = scandir($this->fixture->rootDir);
        self::assertNotFalse($names);

        return array_map($this->fixture->readRemote(...), array_values(array_diff($names, ['.', '..', 'from.txt'])));
    }

    /** Leaves the client without a session: the server is gone until the policy gives up. */
    private function loseTheServer(SftpClient $client): void
    {
        $this->dropSession();
        $this->serverIsGone = true;

        try {
            $client->download('/from.txt', $this->fixture->rootDir . '/to.txt');
            self::fail('expected ConnectionException');
        } catch (ConnectionException) {
        }
    }

    /** Pins the host key of its first session. Every later session shows another one. */
    private function clientThatMeetsAnotherKey(RetryPolicyInterface $policy): SftpClient
    {
        [$pinned, $other] = [str_repeat('a', 40), str_repeat('b', 40)];
        $this->ssh2->method('fingerprintFlags')->willReturn(1);
        $this->ssh2->method('fingerprint')->willReturnCallback(
            fn(): string => $this->sessions === 0 ? $pinned : $other,
        );
        $client = new SftpClient(false, $this->ssh2, $policy);
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));

        return $client->connect(
            'example.com',
            expectedFingerprint: $pinned,
            fingerprintAlgorithm: FingerprintAlgorithm::Sha1,
        );
    }

    /**
     * Retries five times after `$delayMs` and records each question. The
     * 20th question throws, so that a loop without an end fails its test.
     *
     * @return RetryPolicyInterface&object{asked: list<int>}
     */
    private function countingPolicy(int $delayMs = 1): RetryPolicyInterface
    {
        return new class ($delayMs, $this->moment(...)) implements RetryPolicyInterface {
            /** @var list<int> the attempt number of each question */
            public array $asked = [];

            public function __construct(private readonly int $delayMs, private readonly \Closure $moment) {}

            public function nextDelayMs(int $attempt, SshException $lastError): int
            {
                $this->asked[] = $attempt;
                if (\count($this->asked) === 20) {
                    throw new \LogicException('the retry loop does not end');
                }
                ($this->moment)('question ' . $attempt);

                return $attempt > 5 ? 0 : $this->delayMs;
            }
        };
    }

    private function uri(object $handle, string $path): string
    {
        return 'ssh2.sftp://' . $handle->id . '/' . ltrim($path, '/');
    }

    /** Whether the server behind `$handle` answers a direct call at all. */
    private function answers(object $handle, string $call, string $path): bool
    {
        $uri = $this->uri($handle, $path);
        if (FakeSftpStreamWrapper::$beforeCall !== null) {
            (FakeSftpStreamWrapper::$beforeCall)($call, $uri);
        }

        return ! FakeSftpStreamWrapper::isDead($uri);
    }

    // ─── trees ────────────────────────────────────────────────────────

    private function plantTree(): void
    {
        foreach (self::FILES as $path => $contents) {
            $this->fixture->writeRemote('/tree/' . $path, $contents);
        }
    }

    /**
     * @return list<string> every file and directory on the server, sorted
     */
    private function remotePaths(): array
    {
        $paths = [];
        $entries = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->fixture->rootDir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST,
        );
        foreach ($entries as $entry) {
            $paths[] = substr($entry->getPathname(), \strlen($this->fixture->rootDir));
        }
        sort($paths);

        return $paths;
    }

    private function local(): string
    {
        return $this->fixture->rootDir . '/local';
    }

    private function assertTreeArrived(DownloadResult $result): void
    {
        foreach (self::FILES as $path => $contents) {
            self::assertStringEqualsFile($this->local() . '/' . $path, $contents);
        }
        self::assertSame(\count(self::FILES), $result->filesTransferred);
        self::assertSame(self::BYTES, $result->bytesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame([], $result->failures);
        self::assertSame(2, $this->sessions);
    }

    /**
     * A local directory of three files, all but one of which the server has
     * already. DirectoryIterator gives names in disk order, so that order is
     * read back first: the file the server lacks is the one met first.
     *
     * @return array{string, list<string>} the new file's name, then the existing ones in the order they are met
     */
    private function plantUpload(): array
    {
        foreach (['1.txt', '2.txt', '3.txt'] as $name) {
            $this->fixture->writeRemote('/src/' . $name, 'LOCAL ' . $name);
        }
        $names = [];
        foreach (new \DirectoryIterator($this->source()) as $info) {
            if (! $info->isDot()) {
                $names[] = $info->getBasename();
            }
        }
        [$new, $existing] = [$names[0], \array_slice($names, 1)];
        foreach ($existing as $name) {
            $this->fixture->writeRemote('/dst/' . $name, 'SERVER');
        }

        return [$new, $existing];
    }

    private function source(): string
    {
        return $this->fixture->rootDir . '/src';
    }

    /**
     * @param list<string> $names
     * @return list<string> the local paths of those names, as uploadDirectory() reports them
     */
    private function sources(array $names): array
    {
        return array_map(fn(string $name): string => $this->source() . '/' . $name, $names);
    }

    /** @param list<string> $existing */
    private function assertKept(array $existing): void
    {
        foreach ($existing as $name) {
            self::assertSame('SERVER', $this->fixture->readRemote('/dst/' . $name));
        }
    }

    /** @param list<string> $existing */
    private function assertKeptAndSkipped(UploadResult $result, string $new, array $existing): void
    {
        $this->assertKept($existing);
        self::assertSame('LOCAL ' . $new, $this->fixture->readRemote('/dst/' . $new));
        self::assertSame($this->sources($existing), $result->skipped);
        self::assertSame(1, $result->filesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame(2, $this->sessions);
    }

    /**
     * @return list<string>
     */
    private function failedPaths(DownloadResult|UploadResult $result): array
    {
        return array_map(static fn(DirectoryFailure $f): string => $f->path, $result->failures);
    }

    /**
     * @return list<string>
     */
    private function failureClasses(DownloadResult|UploadResult $result): array
    {
        return array_map(static fn(DirectoryFailure $f): string => $f->exceptionClass, $result->failures);
    }

    /**
     * @param iterable<RemoteEntry> $walk
     * @return array<string, array{EntryType, int|null}>
     */
    private function entries(iterable $walk, bool $dropAfterFirst = false): array
    {
        $entries = [];
        foreach ($walk as $entry) {
            if ($dropAfterFirst && $entries === []) {
                $this->dropSession();
            }
            $entries[$entry->path] = [$entry->type, $entry->size];
            self::assertLessThan(200, \count($entries), 'the walk does not end');
        }

        return $entries;
    }

    /**
     * What walk() yields for {@see plantTree()}, in its order.
     *
     * @return array<string, array{EntryType, int|null}>
     */
    private function wholeTree(): array
    {
        return [
            '/tree/a.txt' => [EntryType::File, 1],
            '/tree/b.txt' => [EntryType::File, 2],
            '/tree/nested/d.txt' => [EntryType::File, 4],
            '/tree/nested/deep/e.txt' => [EntryType::File, 5],
            '/tree/nested/deep' => [EntryType::Directory, null],
            '/tree/nested' => [EntryType::Directory, null],
            '/tree/z.txt' => [EntryType::File, 7],
        ];
    }
}

<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthDispatcher;
use IDCT\Networking\Ssh\Auth\AuthFailureRateLimiter;
use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Checksum\RemoteHasherInterface;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\EntryType;
use IDCT\Networking\Ssh\Directory\RemoteEntry;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\AuthenticationException;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\ConnectionException;
use IDCT\Networking\Ssh\Exception\RemoteFilesystemException;
use IDCT\Networking\Ssh\Exception\SshException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Path\PathValidator;
use IDCT\Networking\Ssh\Progress\ProgressListenerInterface;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryClassifier;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\CapturingLogger;
use IDCT\Networking\Ssh\Tests\Support\FakeClock;
use IDCT\Networking\Ssh\Tests\Support\FakeSftpStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use IDCT\Networking\Ssh\Transfer\StreamCopier;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/Support/hrtime.php';

/**
 * `setRequestTimeout()` (#116): a server that goes silent in the middle of a
 * call, and answers late.
 *
 * libssh2 gives the late answer to the next request of the same kind, so a
 * session on which one request got no answer must not be asked anything
 * again. The fake server here loses the requests that {@see lose()} picks,
 * one for each session at most: such a request takes the whole limit on
 * {@see FakeClock} and fails, and every later one would be answered. What the
 * client still asks over a session is in {@see $asked}.
 */
#[CoversClass(SftpClient::class)]
#[CoversClass(StreamCopier::class)]
#[UsesClass(AuthDispatcher::class)]
#[UsesClass(AuthFailureRateLimiter::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(DownloadResult::class)]
#[UsesClass(EntryType::class)]
#[UsesClass(RemoteEntry::class)]
#[UsesClass(SymlinkPolicy::class)]
#[UsesClass(UploadResult::class)]
#[UsesClass(SshException::class)]
#[UsesClass(PathValidator::class)]
#[UsesClass(ExponentialBackoffRetryPolicy::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(RetryClassifier::class)]
final class RequestTimeoutTest extends TestCase
{
    /** Seconds. */
    private const LIMIT = 3;

    private const SECOND = 1_000_000_000;

    private ?SftpFixture $fixture = null;

    private Ssh2FunctionsInterface&MockObject $ssh2;

    private bool $supportsTimeout = true;

    /** Sessions opened so far; also the id of the last one and of its SFTP handle. */
    private int $sessions = 0;

    /** @var list<string> connects, limits and logins, each as `session: what` */
    private array $opening = [];

    /** @var array<int, list<string>> id of a session => the requests over it since {@see client()} */
    private array $asked = [];

    /** @var array<int, int> id of a session => which request over it gets no answer */
    private array $lost = [];

    /** How long the lost request takes, in nanoseconds. */
    private int $wait = self::LIMIT * self::SECOND;

    /** How long each request takes, in nanoseconds. */
    private int $requestsTake = 0;

    /** @var (\Closure(): void)|null a signal handler that runs while the client waits for the lost answer */
    private ?\Closure $meanwhile = null;

    /** How long each login takes, in nanoseconds. */
    private int $loginTakes = 0;

    private bool $loginAnswer = true;

    private bool $hasSubsystem = true;

    protected function setUp(): void
    {
        FakeClock::$now = 1;
        AuthFailureRateLimiter::reset();
        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $this->ssh2->method('supportsTimeout')->willReturnCallback(fn(): bool => $this->supportsTimeout);
        $this->ssh2->method('connect')->willReturnCallback(function (): object {
            $this->opening[] = ++$this->sessions . ': connect';

            return (object) ['id' => $this->sessions];
        });
        $this->ssh2->method('setTimeout')->willReturnCallback(function (object $session, int $seconds): void {
            $this->opening[] = $session->id . ': limit ' . $seconds;
        });
        $this->ssh2->method('authPassword')->willReturnCallback(function (object $session): bool {
            $this->opening[] = $session->id . ': login';
            FakeClock::pass($this->loginTakes);

            return $this->loginAnswer;
        });
        $this->ssh2->method('sftp')->willReturnCallback(
            fn(object $session): object|false => $this->hasSubsystem ? (object) ['id' => $session->id] : false,
        );
        $this->ssh2->method('disconnect')->willReturn(true);
        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            static fn(object $sftp, string $path): string => 'ssh2.sftp://' . $sftp->id . '/' . ltrim($path, '/'),
        );
        $root = fn(string $path): string => $this->fixture?->rootDir . '/' . ltrim($path, '/');
        $answers = [
            'sftpStat' => fn(string $path): array|false => $this->fixture?->sftpStat($path) ?? false,
            'sftpRealpath' => fn(string $path): string|false => $this->fixture?->sftpRealpath($path) ?? false,
            'sftpMkdir' => static fn(string $path, int $mode): bool => @mkdir($root($path), $mode),
            'sftpRmdir' => static fn(string $path): bool => @rmdir($root($path)),
            'sftpUnlink' => static fn(string $path): bool => @unlink($root($path)),
            // As OpenSSH does: an existing target is refused.
            'sftpRename' => static fn(string $from, string $to): bool => ! file_exists($root($to))
                && rename($root($from), $root($to)),
            'scpRecv' => static fn(string $from, string $to): bool => copy($root($from), $to),
            'scpSend' => static fn(string $from, string $to): bool => copy($from, $root($to)),
        ];
        foreach ($answers as $name => $answer) {
            $this->ssh2->method($name)->willReturnCallback(
                function (object $handle, mixed ...$arguments) use ($name, $answer): mixed {
                    $this->request($name, $handle->id);
                    clearstatcache();

                    return isset(FakeSftpStreamWrapper::$deadHandles[$handle->id]) ? false : $answer(...$arguments);
                },
            );
        }
        $this->startServer();
    }

    protected function tearDown(): void
    {
        FakeClock::$now = null;
        AuthFailureRateLimiter::reset();
    }

    // ─── the setting ──────────────────────────────────────────────────

    public function testTheDefaultIsNoLimit(): void
    {
        self::assertNull((new SftpClient(false, $this->ssh2))->getRequestTimeout());
    }

    public function testTheSetterReturnsTheClientAndTheGetterTheValue(): void
    {
        $client = new SftpClient(false, $this->ssh2);

        self::assertSame($client, $client->setRequestTimeout(1));
        self::assertSame(1, $client->getRequestTimeout());
        self::assertNull($client->setRequestTimeout(null)->getRequestTimeout());
    }

    /**
     * @return iterable<string, array{int, bool, string}>
     */
    public static function refusedValues(): iterable
    {
        yield '0' => [0, true, 'must be >= 1 second; got 0'];
        yield 'a negative value' => [-1, true, 'must be >= 1 second; got -1'];
        yield 'an ext-ssh2 without the function' => [10, false, 'from 1.5.0 on'];
        yield 'one above the highest' => [2147483, true, 'must be <= 2147482 seconds; got 2147483.'];
        yield 'the highest integer' => [PHP_INT_MAX, true, 'must be <= 2147482 seconds; got ' . PHP_INT_MAX . '.'];
    }

    #[DataProvider('refusedValues')]
    public function testARefusedValueLeavesTheSettingAsItWas(int $seconds, bool $supported, string $message): void
    {
        $client = (new SftpClient(false, $this->ssh2))->setRequestTimeout(7);
        $this->supportsTimeout = $supported;

        try {
            $client->setRequestTimeout($seconds);
            self::fail('expected ConfigurationException');
        } catch (ConfigurationException $e) {
            self::assertStringContainsString($message, $e->getMessage());
        }
        self::assertSame(7, $client->getRequestTimeout());
        self::assertNull($client->setRequestTimeout(null)->getRequestTimeout());
    }

    public function testTheHighestValueReachesTheSession(): void
    {
        $this->client(limit: 2147482);

        self::assertSame(['1: connect', '1: limit 2147482', '1: login'], $this->opening);
    }

    public function testTheLimitIsSetBetweenTheConnectAndTheLoginAtAReconnectToo(): void
    {
        $client = $this->client(retries: 1);
        $this->lose(1);

        $client->download('/tree/a.txt', $this->local('a.txt'));

        self::assertSame(
            ['1: connect', '1: limit 3', '1: login', '2: connect', '2: limit 3', '2: login'],
            $this->opening,
        );
    }

    public function testWithoutALimitNoneIsSetAndNoRequestIsGivenUp(): void
    {
        $client = $this->client(limit: null);
        $client->setRemoteHasher($this->hasher());
        $this->lose(1, 1000 * self::SECOND);

        self::assertFalse($client->ping());
        self::assertTrue($client->ping());
        $client->upload($this->local('source.txt'), '/new.txt');
        self::assertSame(['1: connect', '1: login', '1: hash'], $this->opening);
    }

    public function testANewValueHoldsFromTheNextSessionOn(): void
    {
        $client = $this->client();
        $client->setRequestTimeout(self::LIMIT + 1);
        $this->lose(1);

        self::assertFalse($client->ping());
        self::assertFalse($client->ping(), 'the session still has the limit it was opened with');
        $client->connect('example.com');
        self::assertTrue($client->ping());
        self::assertSame(['2: connect', '2: limit 4', '2: login'], \array_slice($this->opening, 3));
    }

    // ─── a request without an answer ──────────────────────────────────

    /**
     * Every call that asks the server something, on paths that make it send
     * each kind of request it has.
     *
     * @return array<string, \Closure(SftpClient, \Closure(string): string): mixed>
     */
    private static function calls(): array
    {
        return [
            'ping()' => static fn(SftpClient $c): bool => $c->ping(),
            'stat()' => static fn(SftpClient $c): int => $c->stat('/tree/a.txt')['size'],
            'fileExists()' => static fn(SftpClient $c): bool => $c->fileExists('tree/a.txt'),
            'remove()' => static fn(SftpClient $c): mixed => $c->remove('/tree/a.txt'),
            'rename()' => static fn(SftpClient $c): mixed => $c->rename('/tree/a.txt', '/tree/new.txt'),
            'makeDirectory()' => static fn(SftpClient $c): mixed => $c->makeDirectory('/new'),
            'makeDirectory(), recursive' => static fn(SftpClient $c): mixed => $c->makeDirectory('/x/y/z', recursive: true),
            'removeDirectory()' => static fn(SftpClient $c): mixed => $c->removeDirectory('/empty'),
            'removeDirectoryTree()' => static fn(SftpClient $c): mixed => $c->removeDirectoryTree('/tree'),
            'getFileList()' => static fn(SftpClient $c): array => $c->getFileList('/tree'),
            'upload() onto a file' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->upload($local('source.txt'), '/tree/a.txt'),
            'uploadDirectory() onto files' => static fn(SftpClient $c, \Closure $local): UploadResult
                => $c->uploadDirectory($local('up'), '/tree'),
            ...self::retriedCalls(),
        ];
    }

    /**
     * The calls that are retried after any of their requests.
     *
     * @return array<string, \Closure(SftpClient, \Closure(string): string): mixed>
     */
    private static function retriedCalls(): array
    {
        return [
            'walk()' => static fn(SftpClient $c): array => array_map(
                static fn(RemoteEntry $e): array => [$e->path, $e->type, $e->size],
                iterator_to_array($c->walk('/tree', SymlinkPolicy::Follow), false),
            ),
            'download()' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->download('/tree/a.txt', $local('a.txt')),
            'downloadStream()' => static fn(SftpClient $c, \Closure $local): int
                => $c->downloadStream('/tree/a.txt', fopen($local('a.txt'), 'w+b')),
            'resumeDownload()' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->resumeDownload('/tree/a.txt', $local('half.txt')),
            'scpDownload()' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->scpDownload('/tree/a.txt', $local('a.txt')),
            'downloadDirectory()' => static fn(SftpClient $c, \Closure $local): DownloadResult
                => $c->downloadDirectory('/tree', $local('tree')),
            'upload()' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->enableFileSizeVerification()->upload($local('source.txt'), '/new.txt'),
            'uploadStream()' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->uploadStream(fopen($local('source.txt'), 'rb'), 'new.txt'),
            'resumeUpload()' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->resumeUpload($local('source.txt'), '/half.txt'),
            'scpUpload()' => static fn(SftpClient $c, \Closure $local): mixed
                => $c->scpUpload($local('source.txt'), '/new.txt'),
            'uploadDirectory() with Skip' => static fn(SftpClient $c, \Closure $local): UploadResult
                => $c->uploadDirectory($local('up'), '/dest/up', onConflict: ConflictPolicy::Skip),
        ];
    }

    /** Without this, a kind of request that no call here makes would go untested below. */
    public function testTheCallsMakeEveryKindOfRequest(): void
    {
        $kinds = array_unique(array_merge(...array_map($this->requestsOf(...), array_keys(self::calls()))));
        sort($kinds);

        self::assertSame(
            [
                'fstat',
                'lstat',
                'open',
                'opendir',
                'read',
                'readdir',
                'scpRecv',
                'scpSend',
                'sftpMkdir',
                'sftpRealpath',
                'sftpRename',
                'sftpRmdir',
                'sftpStat',
                'sftpUnlink',
                'stat',
                'write',
            ],
            $kinds,
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function callsWithAHandler(): iterable
    {
        foreach (array_keys(self::calls()) as $call) {
            yield $call => [$call, 'none'];
            yield $call . ', closed meanwhile' => [$call, 'close()'];
            yield $call . ', connected again meanwhile' => [$call, 'connect()'];
        }
    }

    /**
     * Each request of the call in turn gets no answer. A handler that closes
     * the client or connects it again while it waits changes nothing for the
     * old session, and the new one is not given up for it.
     */
    #[DataProvider('callsWithAHandler')]
    public function testNothingIsAskedOverASessionAfterARequestWithoutAnAnswer(string $call, string $handler): void
    {
        $requests = $this->requestsOf($call);
        foreach ($requests as $i => $request) {
            $this->startServer();
            $client = $this->client();
            $this->lose($i + 1);
            $this->meanwhile = match ($handler) {
                'none' => null,
                'close()' => static fn(): mixed => $client->close(),
                'connect()' => static fn(): mixed => $client->connect('other.example.com'),
            };
            $case = \sprintf('%s, no answer to request %d (%s)', $call, $i + 1, $request);

            try {
                self::calls()[$call]($client, $this->local(...));
            } catch (ConnectionException|TransferException|RemoteFilesystemException) {
            }

            self::assertSame($handler === 'connect()', $client->ping(), $case);
            self::assertSame(\array_slice($requests, 0, $i + 1), $this->asked[1], $case);
        }
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function retriedCallNames(): iterable
    {
        foreach (array_keys(self::retriedCalls()) as $call) {
            yield $call => [$call];
        }
    }

    /** The old session would answer again, but the call goes on over a new one and ends as if nothing had been. */
    #[DataProvider('retriedCallNames')]
    public function testARetriedCallGoesOnOverANewSession(string $call): void
    {
        $requests = $this->requestsOf($call);
        $files = $this->files();
        $this->startServer();
        $result = $this->comparable(self::calls()[$call]($this->client(), $this->local(...)));

        foreach ($requests as $i => $request) {
            $this->startServer();
            $client = $this->client(retries: 1);
            $this->lose($i + 1);
            $case = \sprintf('%s, no answer to request %d (%s)', $call, $i + 1, $request);

            self::assertEquals($result, $this->comparable(self::calls()[$call]($client, $this->local(...))), $case);
            self::assertSame($files, $this->files(), $case);
            self::assertSame(2, $this->sessions, $case);
        }
    }

    public function testARefusalWithinTheLimitKeepsTheSession(): void
    {
        $client = $this->client();
        $this->lose(1, self::LIMIT * self::SECOND - 1);

        try {
            $client->stat('/tree/a.txt');
            self::fail('expected RemoteFilesystemException');
        } catch (RemoteFilesystemException) {
        }
        self::assertSame(5, $client->stat('/tree/a.txt')['size']);
    }

    /** ext-ssh2 is given a second more, so an answer can come after the limit. */
    public function testAnAnswerAfterTheLimitIsAnAnswer(): void
    {
        $client = $this->client();
        $this->requestsTake = self::LIMIT * self::SECOND;

        self::assertSame(5, $client->stat('/tree/a.txt')['size']);
        $client->upload($this->local('source.txt'), '/new.txt');
        self::assertTrue($client->ping());
    }

    public function testAFailedChunkWithinTheLimitKeepsTheSession(): void
    {
        $client = $this->client(retries: 1);
        // open, then the first write
        $this->lose(2, self::LIMIT * self::SECOND - 1);

        $client->upload($this->local('source.txt'), '/new.txt');

        self::assertSame(1, $this->sessions);
    }

    /** Every chunk has the whole limit, also after a listener that took its time. */
    public function testALongTransferIsNotGivenUp(): void
    {
        $client = $this->client(retries: 1);
        $client->setChunkSize(1);
        $slow = $this->createMock(ProgressListenerInterface::class);
        $slow->method('progress')->willReturnCallback(static fn() => FakeClock::pass(self::LIMIT * self::SECOND));
        // open, two writes, and the third one is refused at once
        $this->lose(4, 0);

        $client->upload($this->local('source.txt'), '/new.txt', $slow);

        self::assertSame(1, $this->sessions);
        self::assertSame('payload', $this->fixture?->readRemote('/new.txt'));
    }

    // ─── the local side of a transfer ─────────────────────────────────

    /**
     * The call with the stream that stalls, the name of that stream's call
     * that does, and which one of them.
     *
     * @return iterable<string, array{\Closure(SftpClient, resource): mixed, string, string, int}>
     */
    public static function stallingStreams(): iterable
    {
        $upload = static fn(SftpClient $c, mixed $source): mixed => $c->uploadStream($source, '/new.bin');
        $download = static fn(SftpClient $c, mixed $target): mixed => $c->downloadStream('/tree/a.txt', $target);

        yield 'a source before its first byte' => [$upload, 'big.bin', 'read', 1];
        yield 'a source in the middle' => [$upload, 'big.bin', 'read', 2];
        yield 'a target' => [$download, 'out.bin', 'write', 1];
    }

    /**
     * The server has nothing to do with it, so the session is kept, and the
     * partial can be deleted over it.
     *
     * @param \Closure(SftpClient, resource): mixed $transfer
     */
    #[DataProvider('stallingStreams')]
    public function testALocalStreamThatStallsAndFailsKeepsTheSession(
        \Closure $transfer,
        string $name,
        string $operation,
        int $nth,
    ): void {
        // More than one read of PHP's 8192 bytes, so that there is a middle.
        $this->fixture?->writeRemote('/local/big.bin', str_repeat('x', 10_000));
        $client = $this->client();
        $stream = $this->slowLocal($name, $operation === 'read' ? 'rb' : 'wb', $operation, $nth);

        try {
            $transfer($client, $stream);
            self::fail('expected TransferException');
        } catch (TransferException) {
        }

        self::assertTrue($client->ping());
        self::assertSame(1, $this->sessions);
        self::assertSame([], preg_grep('/\.partial-/', array_keys($this->files())));
    }

    public function testTheTimeOfASlowSourceDoesNotCountForTheWriteAfterIt(): void
    {
        $client = $this->client();
        $source = $this->slowLocal('source.txt', 'rb', 'read', 1, fails: false);
        // open, then the write: refused at once
        $this->lose(2, 0);

        try {
            $client->uploadStream($source, '/new.txt');
            self::fail('expected TransferException');
        } catch (TransferException) {
        }

        self::assertTrue($client->ping());
    }

    public function testAWriteWithoutAnAnswerAfterASlowSourceCostsTheSession(): void
    {
        $client = $this->client();
        $source = $this->slowLocal('source.txt', 'rb', 'read', 1, fails: false);
        // open, then the write
        $this->lose(2);

        try {
            $client->uploadStream($source, '/new.txt');
            self::fail('expected TransferException');
        } catch (TransferException) {
        }

        self::assertFalse($client->ping());
        self::assertSame(['open', 'write'], $this->asked[1]);
    }

    // ─── more than one session without an answer ──────────────────────

    /** The older request returns last, and its mark must not take the place of the newer one. */
    public function testASessionConnectedWhileARequestWaitsIsMarkedAsWell(): void
    {
        $client = $this->client();
        // the stat, then the rename
        $this->lose(2);
        $this->lose(1, session: 2);
        $this->meanwhile = function () use ($client): void {
            $this->meanwhile = null;
            $client->connect('other.example.com');
            self::assertFalse($client->ping());
        };

        try {
            $client->rename('/tree/a.txt', '/tree/new.txt');
            self::fail('expected RemoteFilesystemException');
        } catch (RemoteFilesystemException) {
        }

        self::assertFalse($client->ping());
        self::assertSame([1 => ['sftpStat', 'sftpRename'], 2 => ['sftpStat']], $this->asked);
    }

    /**
     * A call can still hold a silent session while a later one drops another
     * and opens the next: the first one's mark has to stay.
     */
    public function testAReconnectForgetsOnlyTheSessionItDrops(): void
    {
        $client = $this->client(retries: 1);
        // the first level of the recursive mkdir, and the first request of the download
        $this->lose(1);
        $this->lose(1, session: 2);
        $logger = new CapturingLogger();
        $logger->afterRecord = function (string $message) use ($client, $logger): void {
            if (str_starts_with($message, 'SSH session gave no answer')) {
                $logger->afterRecord = null;
                $client->connect('other.example.com');
                $client->download('/tree/a.txt', $this->local('a.txt'));
            }
        };
        $client->setLogger($logger);

        try {
            $client->makeDirectory('/x/y/z', recursive: true);
            self::fail('expected RemoteFilesystemException');
        } catch (RemoteFilesystemException) {
        }

        self::assertSame(3, $this->sessions);
        self::assertSame(['sftpMkdir'], $this->asked[1]);
    }

    public function testConnectGivesACleanSession(): void
    {
        $client = $this->client();
        $this->lose(1);
        self::assertFalse($client->ping());

        $client->connect('example.com');

        self::assertSame(5, $client->stat('/tree/a.txt')['size']);
        self::assertSame(2, $this->sessions);
    }

    public function testAListingThatStopsInTheMiddleIsAnErrorAndNotAPartOfTheNames(): void
    {
        $names = array_keys($this->requestsOf('getFileList()'), 'readdir', true);
        self::assertGreaterThan(3, \count($names));
        foreach ($names as $i) {
            $this->startServer();
            $client = $this->client();
            $this->lose($i + 1);

            try {
                $client->getFileList('/tree');
                self::fail('a part of the names was returned');
            } catch (ConnectionException) {
            }
        }
        self::assertSame(1, $this->sessions);
    }

    /** A replace whose rename got no answer: the server can have made it or not, so the message names both places. */
    public function testAReplaceInterruptedByAMissingAnswerSaysWhereTheOldFileCanBe(): void
    {
        $renames = array_keys($this->requestsOf('upload() onto a file'), 'sftpRename', true);
        self::assertCount(3, $renames);
        foreach (\array_slice($renames, 1) as $i) {
            foreach ([null, 'close', 'connect'] as $handler) {
                $this->startServer();
                $client = $this->client(retries: 1);
                $this->lose($i + 1);
                $this->meanwhile = $handler === null ? null : static fn(): mixed => $client->$handler('example.com');

                try {
                    $client->upload($this->local('source.txt'), '/tree/a.txt');
                    self::fail('expected TransferException');
                } catch (TransferException $e) {
                    self::assertStringContainsString('the session dropped while', $e->getMessage());
                }
            }
        }
    }

    // ─── recursive mkdir ──────────────────────────────────────────────

    /**
     * @return iterable<string, array{string, bool, int|null, list<array{string, bool}>}> the path, whether the call
     *         is recursive, the limit, and the path and the recursive flag of each request
     */
    public static function directories(): iterable
    {
        yield 'absolute' => ['/x/y/z', true, self::LIMIT, [['/x', false], ['/x/y', false], ['/x/y/z', false]]];
        yield 'relative' => ['x/y', true, self::LIMIT, [['x', false], ['x/y', false]]];
        yield 'one level' => ['/x', true, self::LIMIT, [['/x', false]]];
        yield 'one letter' => ['x', true, self::LIMIT, [['x', false]]];
        yield 'two slashes' => ['/x//y', true, self::LIMIT, [['/x', false], ['/x/', false], ['/x//y', false]]];
        yield 'with a slash at the end' => ['/x/y/', true, self::LIMIT, [['/x', false], ['/x/y/', false]]];
        yield 'not recursive' => ['/x/y', false, self::LIMIT, [['/x/y', false]]];
        yield 'without a limit' => ['/x/y', true, null, [['/x/y', true]]];
    }

    /**
     * ext-ssh2 sends one request for each level and returns the last answer
     * only: a level without an answer would go unseen. These are the paths
     * it would ask for.
     *
     * @param list<array{string, bool}> $expected
     */
    #[DataProvider('directories')]
    public function testUnderALimitEachLevelOfADirectoryIsARequestOfItsOwn(
        string $path,
        bool $recursive,
        ?int $limit,
        array $expected,
    ): void {
        $asked = [];
        $ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $ssh2->method('supportsTimeout')->willReturn(true);
        $ssh2->method('connect')->willReturn(new \stdClass());
        $ssh2->method('authPassword')->willReturn(true);
        $ssh2->method('sftp')->willReturn(new \stdClass());
        $ssh2->method('sftpMkdir')->willReturnCallback(
            static function (object $sftp, string $path, int $mode, bool $recursive) use (&$asked): bool {
                self::assertSame(0o750, $mode);
                $asked[] = [$path, $recursive];

                return true;
            },
        );
        $this->ssh2 = $ssh2;

        $this->client(limit: $limit)->makeDirectory($path, 0o750, $recursive);

        self::assertSame($expected, $asked);
    }

    // ─── the remote hasher ────────────────────────────────────────────

    /** Reading a command's output takes the limit off the session in ext-ssh2. */
    public function testTheLimitIsSetAgainAfterAHasher(): void
    {
        $client = $this->client();
        $client->setRemoteHasher($this->hasher());

        $client->upload($this->local('source.txt'), '/new.txt');

        self::assertSame(['1: hash', '1: limit 3'], \array_slice($this->opening, 3));
    }

    public function testTheLimitIsSetAgainAfterAHasherThatThrows(): void
    {
        $client = $this->client();
        $client->setRemoteHasher($this->hasher(static fn(): never => throw new TransferException('no sha256sum')));

        try {
            $client->download('/tree/a.txt', $this->local('a.txt'));
            self::fail('expected TransferException');
        } catch (TransferException $e) {
            self::assertSame('no sha256sum', $e->getMessage());
        }

        self::assertSame(['1: hash', '1: limit 3'], \array_slice($this->opening, 3));
    }

    public function testNoLimitIsSetWhenTheHasherClosedTheClient(): void
    {
        $client = $this->client();
        $client->setRemoteHasher($this->hasher(static fn(SftpClient $c): mixed => $c->close()));

        $client->download('/tree/a.txt', $this->local('a.txt'));

        self::assertSame(['1: hash'], \array_slice($this->opening, 3));
    }

    // ─── the login ────────────────────────────────────────────────────

    /**
     * ext-ssh2 also says yes when the first request of a login with a
     * password got no answer. The SFTP subsystem then does not open.
     *
     * @return iterable<string, array{bool}>
     */
    public static function answersToALogin(): iterable
    {
        yield 'false' => [false];
        yield 'true, but the server knows of no login' => [true];
    }

    #[DataProvider('answersToALogin')]
    public function testALoginWithoutAnAnswerSaysSoAndIsNotRetried(bool $answer): void
    {
        $this->loginTakes = self::LIMIT * self::SECOND;
        $this->loginAnswer = $answer;
        $this->hasSubsystem = false;
        $limiter = new AuthFailureRateLimiter();
        $limiter->recordFailure('example.com', 22, 'alice');

        try {
            $this->client(retries: 3, limiter: $limiter);
            self::fail('expected AuthenticationException');
        } catch (AuthenticationException $e) {
            self::assertSame(
                'SSH authentication for user "alice" using Password mode got no answer within 3 s.',
                $e->getMessage(),
            );
        }

        self::assertSame(['1: connect', '1: limit 3', '1: login'], $this->opening);
        self::assertSame(2, $limiter->failureCount('example.com', 22, 'alice'));
    }

    public function testALoginRefusedWithinTheLimitReadsAsBefore(): void
    {
        $this->loginTakes = self::LIMIT * self::SECOND - 1;
        $this->loginAnswer = false;

        $this->expectException(AuthenticationException::class);
        $this->expectExceptionMessage('SSH authentication failed for user "alice"');
        $this->client();
    }

    /** Several answers can each come in time and together take longer than the limit. */
    public function testASlowLoginThatTheServerAcceptedIsOne(): void
    {
        $this->loginTakes = 2 * self::LIMIT * self::SECOND;
        $limiter = new AuthFailureRateLimiter();
        $limiter->recordFailure('example.com', 22, 'alice');

        $client = $this->client(limiter: $limiter);

        self::assertTrue($client->ping());
        self::assertSame(1, $this->sessions);
        self::assertSame(0, $limiter->failureCount('example.com', 22, 'alice'));
    }

    public function testASessionWithoutTheSubsystemIsStillAConnectionProblem(): void
    {
        $this->hasSubsystem = false;

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('Could not initialise SFTP subsystem.');
        $this->client();
    }

    // ─── the fake server ──────────────────────────────────────────────

    /** A new server and local side with the same files each time, and nothing asked yet. */
    private function startServer(): void
    {
        $this->fixture = null; // before the next one: its destructor would unregister the wrapper
        $this->fixture = new SftpFixture();
        $this->fixture->writeRemote('/tree/a.txt', 'aaaaa');
        $this->fixture->writeRemote('/tree/sub/b.txt', 'bb');
        symlink('sub', $this->fixture->rootDir . '/tree/link');
        mkdir($this->fixture->rootDir . '/empty');
        $this->fixture->writeRemote('/.half.txt.resume', 'pay');
        $this->fixture->writeRemote('/dest/up/old.txt', 'SERVER');
        $this->fixture->writeRemote('/local/source.txt', 'payload');
        $this->fixture->writeRemote('/local/half.txt', 'aa');
        $this->fixture->writeRemote('/local/up/old.txt', 'LOCAL');
        $this->fixture->writeRemote('/local/up/a.txt', 'LOCAL');
        FakeSftpStreamWrapper::$createsParents = false;
        FakeSftpStreamWrapper::$beforeCall = function (string $name, string $uri): void {
            if ($name !== 'openAnswer') {
                $this->request($name, (int) parse_url($uri, PHP_URL_HOST));
            }
        };
        $this->sessions = 0;
        $this->opening = [];
        $this->lost = [];
        $this->meanwhile = null;
    }

    private function client(
        ?int $limit = self::LIMIT,
        int $retries = 0,
        ?AuthFailureRateLimiter $limiter = null,
    ): SftpClient {
        $client = new SftpClient(false, $this->ssh2, $this->policy($retries));
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $client->setAuthFailureRateLimiter($limiter);
        $client->setRequestTimeout($limit);
        $client->connect('example.com');
        $this->asked = [];

        return $client;
    }

    private function policy(int $retries): RetryPolicyInterface
    {
        return $retries === 0 ? new NoRetryPolicy() : new ExponentialBackoffRetryPolicy($retries, 1, 1, 0.0);
    }

    /** The `$nth` request over `$session` from now on gets no answer, for `$wait` nanoseconds. */
    private function lose(int $nth, int $wait = self::LIMIT * self::SECOND, int $session = 1): void
    {
        $this->lost[$session] = $nth;
        $this->wait = $wait;
    }

    /** Every request comes by here before it is answered. A dead handle makes that one request fail. */
    private function request(string $name, int $session): void
    {
        FakeSftpStreamWrapper::$deadHandles = [];
        $this->asked[$session][] = $name;
        FakeClock::pass($this->requestsTake);
        if (\count($this->asked[$session]) === ($this->lost[$session] ?? 0)) {
            FakeClock::pass($this->wait);
            if ($this->meanwhile !== null) {
                ($this->meanwhile)();
            }
            // Only now: the handler's own requests clear the dead handles.
            FakeSftpStreamWrapper::$deadHandles[$session] = true;
        }
    }

    /**
     * A stream of the caller's on the fake clock: the local file `$name`,
     * opened through the stream wrapper as if on a server `local`. Its `$nth`
     * `$operation` (`read` or `write`) takes the whole limit, and then fails
     * unless `$fails` is false.
     *
     * @return resource
     */
    private function slowLocal(string $name, string $mode, string $operation, int $nth, bool $fails = true): mixed
    {
        $server = FakeSftpStreamWrapper::$beforeCall;
        self::assertNotNull($server);
        $seen = 0;
        FakeSftpStreamWrapper::$beforeCall = static function (string $call, string $uri) use (
            $server,
            $operation,
            $nth,
            $fails,
            &$seen,
        ): void {
            if (parse_url($uri, PHP_URL_HOST) !== 'local') {
                $server($call, $uri);

                return;
            }
            FakeSftpStreamWrapper::$deadHandles = [];
            if ($call === $operation && ++$seen === $nth) {
                FakeClock::pass(self::LIMIT * self::SECOND);
                if ($fails) {
                    FakeSftpStreamWrapper::$deadHandles['local'] = true;
                }
            }
        };
        $stream = fopen('ssh2.sftp://local/local/' . $name, $mode);
        self::assertIsResource($stream);

        return $stream;
    }

    /**
     * @return list<string> what the call asks a server that answers everything
     */
    private function requestsOf(string $call): array
    {
        $this->startServer();
        self::calls()[$call]($this->client(), $this->local(...));
        self::assertNotEmpty($this->asked[1]);

        return $this->asked[1];
    }

    /** The fake server shares its root with the local side: /local there is where local files are. */
    private function local(string $name): string
    {
        return $this->fixture?->rootDir . '/local/' . $name;
    }

    /**
     * @return array<string, string> path => contents of every file, on the server and on the local side
     */
    private function files(): array
    {
        $files = [];
        $root = (string) $this->fixture?->rootDir;
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)) as $file) {
            $files[substr($file->getPathname(), \strlen($root))] = $file->isDir() ? '' : (string) file_get_contents($file->getPathname());
        }
        ksort($files);

        return $files;
    }

    /** What a call returned, without the client and the root of this server in it. */
    private function comparable(mixed $result): mixed
    {
        if ($result instanceof SftpClient) {
            return null;
        }
        if ($result instanceof UploadResult || $result instanceof DownloadResult) {
            $root = (string) $this->fixture?->rootDir;

            return [
                $result->filesTransferred,
                $result->bytesTransferred,
                str_replace($root, '', $result->skipped),
                \count($result->failures),
            ];
        }

        return $result;
    }

    /**
     * A hasher that answers right, after `$first` has run.
     *
     * @param (\Closure(SftpClient): mixed)|null $first
     */
    private function hasher(?\Closure $first = null): RemoteHasherInterface
    {
        $hasher = $this->createMock(RemoteHasherInterface::class);
        $hasher->method('algorithm')->willReturn('sha256');
        $hasher->method('hash')->willReturnCallback(function (SftpClient $client, string $path) use ($first): string {
            $this->opening[] = $this->sessions . ': hash';
            if ($first !== null) {
                $first($client);
            }

            return hash('sha256', (string) $this->fixture?->readRemote($path));
        });

        return $hasher;
    }
}

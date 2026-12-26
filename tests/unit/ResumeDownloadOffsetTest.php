<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Checksum\RemoteHasherInterface;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\FlakyRemoteStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\NoUpdateModeStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\RecordingProgressListener;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * `resumeDownload()` with an explicit offset (#57).
 *
 * The local file is opened for appending, so the client cuts it back to
 * the offset before the copy: a call, and every retry of it, writes from
 * the offset. An offset the local file does not reach is refused.
 *
 * The remote side is {@see FlakyRemoteStreamWrapper} holding
 * `AAAABBBBCCCC`, read in chunks of 4. The `sftpStat` double answers
 * with a size and touches no file: a local stat of its own would replace
 * the entry in PHP's stat cache that one test depends on.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(ExponentialBackoffRetryPolicy::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(ConfigurationException::class)]
#[UsesClass(TransferException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
final class ResumeDownloadOffsetTest extends TestCase
{
    private const CONTENT = 'AAAABBBBCCCC';

    private const REMOTE_SOURCE = '/down/source.bin';

    /** The local file through a stream wrapper that has no stream_truncate(). */
    private const UNTRUNCATABLE = 'ssh2.sftp://1/local.bin';

    private SftpFixture $fixture;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    private int $remoteSize = 12;

    protected function setUp(): void
    {
        $this->fixture = new SftpFixture();
        FlakyRemoteStreamWrapper::register($this->fixture->rootDir);
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);

        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $this->ssh2->method('connect')->willReturn(new \stdClass());
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn(new \stdClass());
        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            static fn(mixed $h, string $p): string => FlakyRemoteStreamWrapper::uri($p),
        );
        $this->ssh2->method('sftpStat')->willReturnCallback(
            fn(): array => ['size' => $this->remoteSize],
        );
    }

    protected function tearDown(): void
    {
        FlakyRemoteStreamWrapper::unregister();
        NoUpdateModeStreamWrapper::unregister();
    }

    public function testARetryStartsAtTheExplicitOffsetAgain(): void
    {
        $local = $this->localFile('AAAA');
        FlakyRemoteStreamWrapper::$failReadAt = 2;
        $progress = new RecordingProgressListener();

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, 4, $progress);

        self::assertSame(self::CONTENT, file_get_contents($local));
        self::assertSame(2, $this->attempts($progress));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function localFilesLongerThanTheOffset(): iterable
    {
        yield 'shorter than the remote file' => ['AAAAxxxx'];
        yield 'longer than the remote file' => ['AAAAxxxxyyyyzzzz'];
    }

    #[DataProvider('localFilesLongerThanTheOffset')]
    public function testCutsALongerLocalFileBackToTheOffset(string $before): void
    {
        $local = $this->localFile($before);

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, 4);

        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    public function testAFailedCopyLeavesWhatItWroteFromTheOffset(): void
    {
        $local = $this->localFile('AAAAxxxxyyyy');
        FlakyRemoteStreamWrapper::$failReadAt = 2;
        $client = $this->client(new NoRetryPolicy());

        try {
            $client->resumeDownload(self::REMOTE_SOURCE, $local, 4);
            self::fail('expected a TransferException');
        } catch (TransferException $e) {
            self::assertStringStartsWith('Failed to copy remote stream to local file: ', $e->getMessage());
        }

        self::assertSame('AAAABBBB', file_get_contents($local));

        $client->resumeDownload(self::REMOTE_SOURCE, $local);

        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    public function testARemoteFileThatDoesNotOpenLeavesTheLocalFileAsItWas(): void
    {
        $local = $this->localFile('AAAABBBB');
        FlakyRemoteStreamWrapper::$failOpenAt = 1;

        try {
            $this->client(new NoRetryPolicy())->resumeDownload(self::REMOTE_SOURCE, $local, 4);
            self::fail('expected a TransferException');
        } catch (TransferException $e) {
            self::assertStringStartsWith('Unable to open remote file: ', $e->getMessage());
        }

        self::assertSame('AAAABBBB', file_get_contents($local));
    }

    /**
     * @return iterable<string, array{int, ?string}>
     */
    public static function offsetsBeyondTheLocalFile(): iterable
    {
        yield 'offset 6, local file of 3 bytes' => [6, 'AAA'];
        yield 'offset 6, no local file' => [6, null];
        yield 'offset at the remote size, local file of 4 bytes' => [12, 'AAAA'];
    }

    #[DataProvider('offsetsBeyondTheLocalFile')]
    public function testRefusesAnOffsetBeyondTheLocalFile(int $offset, ?string $before): void
    {
        $local = $this->localFile($before);

        try {
            $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, $offset);
            self::fail('expected a ConfigurationException');
        } catch (ConfigurationException $e) {
            self::assertSame(
                \sprintf(
                    'Resume offset %d exceeds local file size %d for %s.',
                    $offset,
                    \strlen((string) $before),
                    $local,
                ),
                $e->getMessage(),
            );
        }

        self::assertSame($before, is_file($local) ? file_get_contents($local) : null);
        self::assertSame(0, FlakyRemoteStreamWrapper::$opens);
    }

    public function testAnOffsetAtTheRemoteSizeCutsALongerLocalFile(): void
    {
        $local = $this->localFile(self::CONTENT . 'zzzz');

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, 12);

        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    /**
     * @return iterable<string, array{?int}>
     */
    public static function offsetsForACompleteFile(): iterable
    {
        yield 'explicit offset at the remote size' => [12];
        yield 'null offset' => [null];
    }

    #[DataProvider('offsetsForACompleteFile')]
    public function testACompleteLocalFileIsANoOp(?int $offset): void
    {
        $local = $this->localFile(self::CONTENT);

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, $offset);

        self::assertSame(self::CONTENT, file_get_contents($local));
        self::assertSame(0, FlakyRemoteStreamWrapper::$opens);
    }

    public function testAnEmptyRemoteFileEmptiesALongerLocalFileAtOffsetZero(): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, '');
        $this->remoteSize = 0;
        $local = $this->localFile('xxxx');

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, 0);

        self::assertSame('', file_get_contents($local));
    }

    public function testADestinationThatCannotBeCutFailsWithoutARetry(): void
    {
        $local = $this->localFile('AAAAxxxx');
        $progress = new RecordingProgressListener();

        try {
            $this->client()->resumeDownload(self::REMOTE_SOURCE, self::UNTRUNCATABLE, 4, $progress);
            self::fail('expected a TransferException');
        } catch (TransferException $e) {
            self::assertSame(
                'Could not truncate the local file to resume offset 4: ' . self::UNTRUNCATABLE,
                $e->getMessage(),
            );
        }

        self::assertSame(1, $this->attempts($progress));
        self::assertSame(['started', 'failed'], $progress->eventNames());
        self::assertSame('AAAAxxxx', file_get_contents($local));
    }

    /**
     * @return iterable<string, array{?int, string}>
     */
    public static function offsetsThatNeedNoCut(): iterable
    {
        yield 'null offset' => [null, 'AAAA'];
        yield 'offset zero onto a longer file' => [0, 'xxxxxxxxxxxxxxxx'];
    }

    #[DataProvider('offsetsThatNeedNoCut')]
    public function testADestinationThatCannotBeCutStillWorksWithoutACut(?int $offset, string $before): void
    {
        $local = $this->localFile($before);

        $this->client()->resumeDownload(self::REMOTE_SOURCE, self::UNTRUNCATABLE, $offset);

        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    public function testReadsTheLocalSizePastPhpsStatCache(): void
    {
        $client = $this->client();
        // Any `include` drops PHP's stat cache too, so one resume runs
        // first and no assertion sits between priming the cache and the
        // call: nothing is left to autoload there.
        $client->resumeDownload(self::REMOTE_SOURCE, $this->localFile('AAAAxxxx'), 4);
        $local = $this->localFile('AAAA');
        // PHP 8.2 keeps the warm-up's size cached through our own writes.
        clearstatcache();
        filesize($local);
        $process = proc_open(
            [\PHP_BINARY, '-r', 'file_put_contents($argv[1], "xxxx", FILE_APPEND);', '--', $local],
            [],
            $pipes,
        );
        $exit = $process === false ? null : proc_close($process);
        $cached = filesize($local);

        $client->resumeDownload(self::REMOTE_SOURCE, $local, 4);

        self::assertSame(0, $exit);
        // The cache was still stale at the call: without that the test
        // could not fail.
        self::assertSame(4, $cached);
        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    public function testARetryWithoutAnOffsetResumesFromTheNewLocalSize(): void
    {
        $local = $this->localFile('AAAA');
        FlakyRemoteStreamWrapper::$failReadAt = 2;
        $progress = new RecordingProgressListener();

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, null, $progress);

        self::assertSame(self::CONTENT, file_get_contents($local));
        self::assertSame(2, $this->attempts($progress));
    }

    public function testOffsetZeroReplacesALongerLocalFile(): void
    {
        $local = $this->localFile('xxxxxxxxxxxxxxxx');

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $local, 0);

        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    /**
     * @return iterable<string, array{?int, bool}>
     */
    public static function emptyDownloadsWithoutALocalFile(): iterable
    {
        yield 'null offset' => [null, false];
        yield 'offset zero' => [0, false];
        yield 'null offset, with a hasher' => [null, true];
        yield 'offset zero, with a hasher' => [0, true];
    }

    #[DataProvider('emptyDownloadsWithoutALocalFile')]
    public function testAnEmptyRemoteFileCreatesTheMissingLocalFile(?int $offset, bool $withHasher): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, '');
        $this->remoteSize = 0;
        $local = $this->localFile(null);
        $client = $this->client();
        if ($withHasher) {
            $client->setRemoteHasher($this->hasherOf(''));
        }

        $client->resumeDownload(self::REMOTE_SOURCE, $local, $offset);

        self::assertFileExists($local);
        self::assertSame('', file_get_contents($local));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function placesThatCannotBeWritten(): iterable
    {
        yield 'a directory' => ['/dir'];
        yield 'a missing folder' => ['/missing/local.bin'];
    }

    #[DataProvider('placesThatCannotBeWritten')]
    public function testAnEmptyRemoteFileFailsWhereANonEmptyOneDoes(string $local): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, '');
        $this->remoteSize = 0;
        mkdir($this->fixture->rootDir . '/dir');

        $this->expectException(TransferException::class);
        $this->expectExceptionMessage('Unable to open local file for writing: ');

        $this->client()->resumeDownload(self::REMOTE_SOURCE, $this->fixture->rootDir . $local);
    }

    public function testOffsetZeroDownloadsADifferingFinishedFileAgain(): void
    {
        $local = $this->localFile('xxxxBBBBCCCC');
        $client = $this->client();
        $client->setRemoteHasher($this->hasherOf(self::CONTENT));

        $client->resumeDownload(self::REMOTE_SOURCE, $local, 0);

        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    public function testResumesIntoADestinationThatOpensInNoUpdateMode(): void
    {
        $local = $this->localFile('AAAA');
        NoUpdateModeStreamWrapper::register($this->fixture->rootDir);

        $this->client()->resumeDownload(self::REMOTE_SOURCE, NoUpdateModeStreamWrapper::uri('local.bin'));

        self::assertSame(self::CONTENT, file_get_contents($local));
    }

    // ─── helpers ──────────────────────────────────────────────────────

    /** A hasher that answers with the SHA-256 of $content, whatever the path. */
    private function hasherOf(string $content): RemoteHasherInterface
    {
        return new class (hash('sha256', $content)) implements RemoteHasherInterface {
            public function __construct(private readonly string $digest) {}

            public function algorithm(): string
            {
                return 'sha256';
            }

            public function hash(SftpClient $client, string $remotePath): string
            {
                return $this->digest;
            }
        };
    }

    private function client(?RetryPolicyInterface $policy = null): SftpClient
    {
        $client = new SftpClient(
            false,
            $this->ssh2,
            $policy ?? new ExponentialBackoffRetryPolicy(5, 1, 1, 0.0),
            true,
            4,
        );
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $client->connect('example.com');

        return $client;
    }

    /** Attempts the retry loop made: each one starts a new transfer. */
    private function attempts(RecordingProgressListener $progress): int
    {
        return \count(array_filter($progress->eventNames(), static fn(string $e): bool => $e === 'started'));
    }

    /** @return string the path of the local file, which holds $content or, for null, does not exist */
    private function localFile(?string $content): string
    {
        $path = $this->fixture->rootDir . '/local.bin';
        if ($content !== null) {
            file_put_contents($path, $content);
        }

        return $path;
    }
}

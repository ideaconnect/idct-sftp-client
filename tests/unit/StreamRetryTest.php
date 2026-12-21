<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\FlakyRemoteStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\RecordingProgressListener;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use IDCT\Networking\Ssh\Tests\Support\UnseekableSourceStreamWrapper;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * Retries of `uploadStream()` and `downloadStream()` after a failure in
 * the middle of the copy (#40).
 *
 * The caller's stream is the one thing an attempt cannot open again, so
 * a retry has to start where the stream was when the call began: the
 * client seeks back to that position, and does not retry a stream that
 * cannot seek back once the failed attempt moved it.
 *
 * The remote side is {@see FlakyRemoteStreamWrapper}: its open, read or
 * write fails once at a chosen call. The client runs with a policy that
 * would retry five times and a chunk size of 4, so `AAAABBBBCCCC` goes
 * out in three chunks, and every test counts the attempts from the
 * progress listener's `started` events.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(ExponentialBackoffRetryPolicy::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(TransferException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
final class StreamRetryTest extends TestCase
{
    private const CONTENT = 'AAAABBBBCCCC';

    private const DESTINATION = '/up/stream.bin';

    private const REMOTE_SOURCE = '/down/source.bin';

    private const UPLOAD_COPY_FAILURE = 'Failed to copy local stream to remote file: ';

    private const DOWNLOAD_COPY_FAILURE = 'Failed to copy remote stream to caller stream for: ';

    private SftpFixture $fixture;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** @var list<resource> streams the test opened, closed in tearDown() */
    private array $streams = [];

    protected function setUp(): void
    {
        $this->fixture = new SftpFixture();
        FlakyRemoteStreamWrapper::register($this->fixture->rootDir);
        UnseekableSourceStreamWrapper::register(self::CONTENT);

        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $this->ssh2->method('connect')->willReturn(new \stdClass());
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn(new \stdClass());
        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            static fn(mixed $h, string $p): string => FlakyRemoteStreamWrapper::uri($p),
        );
        $this->ssh2->method('sftpStat')->willReturnCallback(function (mixed $h, string $p): array|false {
            $abs = $this->abs($p);
            clearstatcache(true, $abs);
            $st = @stat($abs);

            return $st === false ? false : ['size' => $st['size'], 'mode' => $st['mode']];
        });
        $this->ssh2->method('sftpRename')->willReturnCallback(
            fn(mixed $h, string $from, string $to): bool => rename($this->abs($from), $this->abs($to)),
        );
        $this->ssh2->method('sftpUnlink')->willReturnCallback(function (mixed $h, string $p): bool {
            $abs = $this->abs($p);

            return is_file($abs) && unlink($abs);
        });
    }

    protected function tearDown(): void
    {
        foreach ($this->streams as $stream) {
            if (\is_resource($stream)) {
                fclose($stream);
            }
        }
        FlakyRemoteStreamWrapper::unregister();
        UnseekableSourceStreamWrapper::unregister();
    }

    // ─── uploadStream() ───────────────────────────────────────────────

    /**
     * @return iterable<string, array{int}>
     */
    public static function failingWrites(): iterable
    {
        yield 'the second write fails (4 bytes sent, 8 read)' => [2];
        yield 'the first write fails (0 bytes sent, 4 read)' => [1];
    }

    #[DataProvider('failingWrites')]
    public function testRetriesASeekableSourceFromItsStart(int $failingWrite): void
    {
        $source = $this->memory(self::CONTENT);
        FlakyRemoteStreamWrapper::$failWriteAt = $failingWrite;
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, progress: $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(2, $this->attempts($progress));
    }

    public function testExpectedSizeCountsTheRetriedCopyFromItsStart(): void
    {
        $source = $this->memory(self::CONTENT);
        FlakyRemoteStreamWrapper::$failWriteAt = 2;
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, 12, $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(2, $this->attempts($progress));
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function unseekableSourcesAndFailingWrites(): iterable
    {
        foreach (['user stream wrapper' => 'wrapper', 'socket' => 'socket'] as $label => $kind) {
            yield $label . ', the second write fails' => [$kind, 2];
            yield $label . ', the first write fails' => [$kind, 1];
        }
    }

    #[DataProvider('unseekableSourcesAndFailingWrites')]
    public function testDoesNotRetryAnUnseekableSourceTheFailedAttemptRead(string $kind, int $failingWrite): void
    {
        $source = $this->unseekableSource($kind);
        FlakyRemoteStreamWrapper::$failWriteAt = $failingWrite;
        $progress = new RecordingProgressListener();

        $e = $this->uploadExpectingFailure($source, $progress);

        self::assertStringStartsWith(self::UPLOAD_COPY_FAILURE, $e->getMessage());
        self::assertNull($e->getPrevious());
        self::assertSame(1, $this->attempts($progress));
        self::assertFalse($this->fixture->remoteExists(self::DESTINATION));
    }

    public function testRetriesFromThePositionTheSourceWasAtWhenTheCallBegan(): void
    {
        $source = $this->memory('HEADER' . self::CONTENT);
        fseek($source, 6);
        FlakyRemoteStreamWrapper::$failWriteAt = 2;
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, progress: $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(2, $this->attempts($progress));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unseekableSources(): iterable
    {
        yield 'user stream wrapper' => ['wrapper'];
        yield 'socket' => ['socket'];
    }

    #[DataProvider('unseekableSources')]
    public function testRetriesAnUnseekableSourceTheFailedAttemptDidNotRead(string $kind): void
    {
        $source = $this->unseekableSource($kind);
        FlakyRemoteStreamWrapper::$failOpenAt = 1;
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, progress: $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(2, $this->attempts($progress));
    }

    #[DataProvider('unseekableSources')]
    public function testSendsAnUnseekableSourceThatDoesNotFailInOneAttempt(string $kind): void
    {
        $source = $this->unseekableSource($kind);
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, progress: $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(1, $this->attempts($progress));
    }

    #[DataProvider('unseekableSources')]
    public function testARefusedRetryRaisesNoWarning(string $kind): void
    {
        $source = $this->unseekableSource($kind);
        FlakyRemoteStreamWrapper::$failWriteAt = 2;
        $warnings = [];
        // An error raised under `@` leaves only these levels in
        // error_reporting() (PHPUnit's own handler tells them apart the
        // same way): those are the ones the client suppressed on purpose.
        $insuppressible = \E_ERROR | \E_PARSE | \E_CORE_ERROR | \E_COMPILE_ERROR | \E_USER_ERROR | \E_RECOVERABLE_ERROR;
        set_error_handler(static function (int $errno, string $message) use (&$warnings, $insuppressible): bool {
            if ((error_reporting() & ~$insuppressible) === 0) {
                return false;
            }
            $warnings[] = $message;

            return true;
        });

        try {
            $this->uploadExpectingFailure($source, new RecordingProgressListener());
        } finally {
            restore_error_handler();
        }

        self::assertSame([], $warnings);
    }

    public function testAPolicyThatGivesUpLeavesTheSourceWhereTheFailureLeftIt(): void
    {
        $source = $this->memory(self::CONTENT);
        FlakyRemoteStreamWrapper::$failWriteAt = 2;
        $progress = new RecordingProgressListener();

        $this->uploadExpectingFailure($source, $progress, new NoRetryPolicy());

        self::assertSame(8, ftell($source));
        self::assertSame(1, $this->attempts($progress));
    }

    // ─── downloadStream() ─────────────────────────────────────────────

    public function testRetriesADownloadIntoASeekableSinkFromItsStart(): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        $sink = $this->memory('');
        FlakyRemoteStreamWrapper::$failReadAt = 2;
        $progress = new RecordingProgressListener();

        $bytes = $this->client()->downloadStream(self::REMOTE_SOURCE, $sink, $progress);

        self::assertSame(12, $bytes);
        self::assertSame(self::CONTENT, $this->contents($sink));
        self::assertSame(2, $this->attempts($progress));
    }

    public function testRetriesADownloadFromThePositionTheSinkWasAtWhenTheCallBegan(): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        $sink = $this->memory('HEAD');
        fseek($sink, 0, \SEEK_END);
        FlakyRemoteStreamWrapper::$failReadAt = 2;
        $progress = new RecordingProgressListener();

        $bytes = $this->client()->downloadStream(self::REMOTE_SOURCE, $sink, $progress);

        self::assertSame(12, $bytes);
        self::assertSame('HEAD' . self::CONTENT, $this->contents($sink));
        self::assertSame(2, $this->attempts($progress));
    }

    public function testDoesNotRetryADownloadIntoAnUnseekableSinkTheFailedAttemptWroteTo(): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        [$sink, $peer] = $this->socketPair();
        FlakyRemoteStreamWrapper::$failReadAt = 2;
        $progress = new RecordingProgressListener();

        try {
            $this->client()->downloadStream(self::REMOTE_SOURCE, $sink, $progress);
            self::fail('expected a TransferException');
        } catch (TransferException $e) {
            self::assertStringStartsWith(self::DOWNLOAD_COPY_FAILURE, $e->getMessage());
            self::assertNull($e->getPrevious());
        }

        self::assertSame(1, $this->attempts($progress));
        self::assertSame('AAAA', $this->drain($sink, $peer));
    }

    public function testRetriesADownloadIntoAnUnseekableSinkTheFailedAttemptDidNotWriteTo(): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        [$sink, $peer] = $this->socketPair();
        FlakyRemoteStreamWrapper::$failOpenAt = 1;
        $progress = new RecordingProgressListener();

        $bytes = $this->client()->downloadStream(self::REMOTE_SOURCE, $sink, $progress);

        self::assertSame(12, $bytes);
        self::assertSame(2, $this->attempts($progress));
        self::assertSame(self::CONTENT, $this->drain($sink, $peer));
    }

    // ─── helpers ──────────────────────────────────────────────────────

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

    /** @param resource $source */
    private function uploadExpectingFailure(
        mixed $source,
        RecordingProgressListener $progress,
        ?RetryPolicyInterface $policy = null,
    ): TransferException {
        try {
            $this->client($policy)->uploadStream($source, self::DESTINATION, progress: $progress);
        } catch (TransferException $e) {
            return $e;
        }

        self::fail('expected a TransferException');
    }

    /** Attempts the retry loop made: each one starts a new transfer. */
    private function attempts(RecordingProgressListener $progress): int
    {
        return \count(array_filter($progress->eventNames(), static fn(string $e): bool => $e === 'started'));
    }

    /** @return resource a php://memory stream holding $content, at position 0 */
    private function memory(string $content): mixed
    {
        $stream = fopen('php://memory', 'r+b');
        self::assertNotFalse($stream);
        fwrite($stream, $content);
        rewind($stream);
        $this->streams[] = $stream;

        return $stream;
    }

    /**
     * A source that cannot seek back: a user stream wrapper without
     * stream_seek() (reported as seekable) or a socket (reported as not).
     *
     * @return resource
     */
    private function unseekableSource(string $kind): mixed
    {
        if ($kind === 'wrapper') {
            $stream = fopen(UnseekableSourceStreamWrapper::SCHEME . '://source', 'rb');
            self::assertNotFalse($stream);
            self::assertTrue(stream_get_meta_data($stream)['seekable']);
            $this->streams[] = $stream;

            return $stream;
        }

        [$source, $peer] = $this->socketPair();
        fwrite($peer, self::CONTENT);
        fclose($peer);
        self::assertFalse(stream_get_meta_data($source)['seekable']);

        return $source;
    }

    /** @return array{resource, resource} */
    private function socketPair(): array
    {
        $pair = stream_socket_pair(\STREAM_PF_UNIX, \STREAM_SOCK_STREAM, \STREAM_IPPROTO_IP);
        self::assertNotFalse($pair);
        [$a, $b] = $pair;
        $this->streams[] = $a;
        $this->streams[] = $b;

        return [$a, $b];
    }

    /**
     * Everything the client wrote into the socket $sink, read at $peer.
     *
     * @param resource $sink
     * @param resource $peer
     */
    private function drain(mixed $sink, mixed $peer): string
    {
        fclose($sink);
        $received = stream_get_contents($peer);
        self::assertNotFalse($received);

        return $received;
    }

    /** @param resource $stream */
    private function contents(mixed $stream): string
    {
        rewind($stream);
        $contents = stream_get_contents($stream);
        self::assertNotFalse($contents);

        return $contents;
    }

    private function abs(string $remote): string
    {
        return $this->fixture->rootDir . '/' . ltrim($remote, '/');
    }
}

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
use IDCT\Networking\Ssh\Tests\Support\CapturingLogger;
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
#[CoversClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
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

    private const NO_DATA_READY = 'The source stream has no data ready and is not at its end. '
        . 'A non-blocking stream has to be switched with stream_set_blocking($stream, true) before the call.';

    private SftpFixture $fixture;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** @var list<resource> streams the test opened, closed in tearDown() */
    private array $streams = [];

    /** @var list<resource> processes behind the test's pipes, closed in tearDown() */
    private array $processes = [];

    /** @var list<string> local files the test made, removed in tearDown() */
    private array $files = [];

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
        foreach ($this->processes as $process) {
            if (\is_resource($process)) {
                proc_close($process);
            }
        }
        foreach ($this->files as $file) {
            if (is_file($file)) {
                unlink($file);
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

    public function testARefusedRetryLogsNoRetryWarning(): void
    {
        $source = $this->unseekableSource('socket');
        FlakyRemoteStreamWrapper::$failWriteAt = 2;
        $logger = new CapturingLogger();
        $client = $this->client();
        $client->setLogger($logger);

        try {
            $client->uploadStream($source, self::DESTINATION);
            self::fail('expected a TransferException');
        } catch (TransferException $e) {
            self::assertStringStartsWith(self::UPLOAD_COPY_FAILURE, $e->getMessage());
        }

        self::assertFalse($logger->hasMessageContaining('failed, retrying'));
    }

    public function testRetriesASourceWithoutAPositionWhoseRemoteFileWouldNotOpen(): void
    {
        $source = $this->pipeSource(self::CONTENT);
        FlakyRemoteStreamWrapper::$failOpenAt = 1;
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, progress: $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(2, $this->attempts($progress));
    }

    public function testDoesNotRetryASourceWithoutAPositionTheFailedAttemptRead(): void
    {
        $source = $this->pipeSource(self::CONTENT);
        FlakyRemoteStreamWrapper::$failWriteAt = 2;
        $progress = new RecordingProgressListener();

        $e = $this->uploadExpectingFailure($source, $progress);

        self::assertStringStartsWith(self::UPLOAD_COPY_FAILURE, $e->getMessage());
        self::assertNull($e->getPrevious());
        self::assertSame(1, $this->attempts($progress));
        self::assertFalse($this->fixture->remoteExists(self::DESTINATION));
    }

    public function testRetriesASourceOpenedInAppendModeFromItsStart(): void
    {
        $source = fopen($this->localFile(self::CONTENT), 'a+b');
        self::assertNotFalse($source);
        $this->streams[] = $source;
        FlakyRemoteStreamWrapper::$failWriteAt = 2;
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, progress: $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(2, $this->attempts($progress));
    }

    /**
     * What a non-blocking source has sent when the upload reads it, and the
     * file that is at the destination before the call (null: none).
     *
     * @return iterable<string, array{string, string|null}>
     */
    public static function sourcesWithNoDataReady(): iterable
    {
        yield 'some bytes sent, then nothing more' => ['AAAABBBB', null];
        yield 'nothing sent yet, an existing file at the destination' => ['', 'old content'];
    }

    /**
     * A non-blocking stream gives an empty read when its next bytes have
     * not arrived. The other end is still open here, so that read is not
     * the end of the source (#115).
     */
    #[DataProvider('sourcesWithNoDataReady')]
    public function testRefusesASourceWithNoDataReadyThatHasNotEnded(string $sent, ?string $existing): void
    {
        [$source, $peer] = $this->socketPair();
        stream_set_blocking($source, false);
        fwrite($peer, $sent);
        if ($existing !== null) {
            $this->fixture->writeRemote(self::DESTINATION, $existing);
        }
        $progress = new RecordingProgressListener();

        $e = $this->uploadExpectingFailure($source, $progress);

        self::assertSame(self::NO_DATA_READY, $e->getMessage());
        self::assertSame(1, $this->attempts($progress));
        self::assertCount(1, array_keys($progress->eventNames(), 'failed', true));
        self::assertNotContains('completed', $progress->eventNames());
        // No partial beside the destination, which is as it was.
        self::assertSame(
            $existing === null ? ['.', '..'] : ['.', '..', basename(self::DESTINATION)],
            scandir($this->abs(\dirname(self::DESTINATION))),
        );
        self::assertSame($existing ?? false, $this->fixture->readRemote(self::DESTINATION));
    }

    public function testSendsANonBlockingSourceThatHasEnded(): void
    {
        $source = $this->unseekableSource('socket'); // all sent, the other end closed
        stream_set_blocking($source, false);
        $progress = new RecordingProgressListener();

        $this->client()->uploadStream($source, self::DESTINATION, progress: $progress);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
        self::assertSame(1, $this->attempts($progress));
    }

    /**
     * The meta data of `php://temp` has no `eof` key: only feof() can tell
     * that such a source has ended (#115).
     */
    public function testSendsASourceWhoseMetaDataHasNoEofKey(): void
    {
        $source = fopen('php://temp', 'r+b');
        self::assertIsResource($source);
        $this->streams[] = $source;
        fwrite($source, self::CONTENT);
        rewind($source);
        self::assertArrayNotHasKey('eof', stream_get_meta_data($source));

        $this->client()->uploadStream($source, self::DESTINATION);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::DESTINATION));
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

    public function testRetriesADownloadIntoASinkWithoutAPositionWhoseRemoteFileWouldNotOpen(): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        [$sink, $received] = $this->pipeSink();
        FlakyRemoteStreamWrapper::$failOpenAt = 1;
        $progress = new RecordingProgressListener();

        $bytes = $this->client()->downloadStream(self::REMOTE_SOURCE, $sink, $progress);

        self::assertSame(12, $bytes);
        self::assertSame(2, $this->attempts($progress));
        self::assertSame(self::CONTENT, $received());
    }

    public function testDoesNotRetryADownloadIntoASinkWithoutAPositionTheFailedAttemptWroteTo(): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        [$sink, $received] = $this->pipeSink();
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
        self::assertSame('AAAA', $received());
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function appendModes(): iterable
    {
        yield 'ab' => ['ab'];
        yield 'a+b' => ['a+b'];
    }

    #[DataProvider('appendModes')]
    public function testDoesNotRetryADownloadIntoAnAppendModeSinkTheFailedAttemptWroteTo(string $mode): void
    {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        $path = $this->localFile('HEAD');
        $sink = fopen($path, $mode);
        self::assertNotFalse($sink);
        $this->streams[] = $sink;
        FlakyRemoteStreamWrapper::$failReadAt = 2;
        $progress = new RecordingProgressListener();

        try {
            $this->client()->downloadStream(self::REMOTE_SOURCE, $sink, $progress);
            self::fail('expected a TransferException');
        } catch (TransferException $e) {
            self::assertStringStartsWith(self::DOWNLOAD_COPY_FAILURE, $e->getMessage());
            self::assertNull($e->getPrevious());
        }

        fclose($sink);
        self::assertSame('HEADAAAA', file_get_contents($path));
        self::assertSame(1, $this->attempts($progress));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function appendModesAndFailuresBeforeAWrite(): iterable
    {
        foreach (['ab', 'a+b'] as $mode) {
            yield $mode . ', the remote open fails once' => [$mode, 'open'];
            yield $mode . ', the first read fails' => [$mode, 'read'];
        }
    }

    #[DataProvider('appendModesAndFailuresBeforeAWrite')]
    public function testRetriesADownloadIntoAnAppendModeSinkTheFailedAttemptDidNotWriteTo(
        string $mode,
        string $failure,
    ): void {
        $this->fixture->writeRemote(self::REMOTE_SOURCE, self::CONTENT);
        $path = $this->localFile('HEAD');
        $sink = fopen($path, $mode);
        self::assertNotFalse($sink);
        $this->streams[] = $sink;
        if ($failure === 'open') {
            FlakyRemoteStreamWrapper::$failOpenAt = 1;
        } else {
            FlakyRemoteStreamWrapper::$failReadAt = 1;
        }
        $progress = new RecordingProgressListener();

        $bytes = $this->client()->downloadStream(self::REMOTE_SOURCE, $sink, $progress);

        fclose($sink);
        self::assertSame(12, $bytes);
        self::assertSame('HEAD' . self::CONTENT, file_get_contents($path));
        self::assertSame(2, $this->attempts($progress));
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
     * The read end of a pipe from `cat`, which writes $content into it.
     * PHP gives a pipe no position: `ftell()` is false on it (as on
     * `STDIN` behind a shell pipe, or a FIFO).
     *
     * @return resource
     */
    private function pipeSource(string $content): mixed
    {
        $file = $this->localFile($content);
        $process = proc_open(['cat', $file], [1 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        $this->processes[] = $process;
        $source = $pipes[1];
        $this->streams[] = $source;
        self::assertFalse(ftell($source));

        return $source;
    }

    /**
     * The write end of a pipe into `cat`, which copies it into a file,
     * and a function that closes the pipe and returns what `cat` got.
     * `ftell()` is false on the pipe, as on {@see pipeSource()}.
     *
     * @return array{resource, \Closure(): string}
     */
    private function pipeSink(): array
    {
        $file = $this->localFile('');
        $process = proc_open(['cat'], [0 => ['pipe', 'r'], 1 => ['file', $file, 'w']], $pipes);
        self::assertIsResource($process);
        $this->processes[] = $process;
        $sink = $pipes[0];
        $this->streams[] = $sink;
        self::assertFalse(ftell($sink));

        $received = static function () use ($sink, $process, $file): string {
            fclose($sink);
            proc_close($process);
            $contents = file_get_contents($file);
            self::assertNotFalse($contents);

            return $contents;
        };

        return [$sink, $received];
    }

    /** @return string the path of a new local file holding $content */
    private function localFile(string $content): string
    {
        $path = tempnam(sys_get_temp_dir(), 'idct-stream-retry-');
        self::assertNotFalse($path);
        $this->files[] = $path;
        file_put_contents($path, $content);

        return $path;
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

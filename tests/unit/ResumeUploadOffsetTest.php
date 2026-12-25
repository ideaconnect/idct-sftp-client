<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\FakeSftpStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\RecordingProgressListener;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * `resumeUpload()` with an offset the partial does not allow (#58).
 *
 * The partial is opened for update, so a write beyond its end leaves zero
 * bytes in the gap, and bytes beyond the local file's end stay in it. The
 * client asks the open partial for its size and refuses both before it
 * writes.
 *
 * Every test starts with a finished file at the destination. Each session
 * has an SFTP handle with an id of its own, which is also the host of its
 * stream URIs, so one session can be dead while the next one works.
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
final class ResumeUploadOffsetTest extends TestCase
{
    private const CONTENT = '0123456789';

    /** The local file with four more bytes. */
    private const GROWN = '0123456789ABCD';

    private const TARGET = '/up/dest.bin';

    private const PARTIAL = '/up/.dest.bin.resume';

    private const PREVIOUS = 'PREVIOUS';

    private SftpFixture $fixture;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** SFTP sessions opened so far; also the id of the current handle. */
    private int $sessions = 0;

    /** A size for `sftpStat` to answer with while it touches no file; null stats the fixture. */
    private ?int $statAnswer = null;

    /** @var list<string> */
    private array $renames = [];

    /** @var list<string> */
    private array $unlinks = [];

    protected function setUp(): void
    {
        $this->fixture = new SftpFixture();
        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $this->ssh2->method('connect')->willReturn(new \stdClass());
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturnCallback(function (): object {
            $handle = new \stdClass();
            $handle->id = ++$this->sessions;

            return $handle;
        });
        $this->ssh2->method('sftpStreamUri')->willReturnCallback($this->uri(...));
        $this->ssh2->method('sftpStat')->willReturnCallback(function (object $h, string $p): array|false {
            if (FakeSftpStreamWrapper::isDead($this->uri($h, $p))) {
                return false;
            }
            if ($this->statAnswer !== null) {
                return ['size' => $this->statAnswer];
            }
            clearstatcache();

            return @stat($this->fixture->rootDir . $p);
        });
        $this->ssh2->method('sftpRename')->willReturnCallback(function (object $h, string $from, string $to): bool {
            $this->renames[] = $from;

            return rename($this->fixture->rootDir . $from, $this->fixture->rootDir . $to);
        });
        $this->ssh2->method('sftpUnlink')->willReturnCallback(function (object $h, string $p): bool {
            $this->unlinks[] = $p;

            return true;
        });
    }

    /**
     * @return iterable<string, array{int, string, string, bool}>
     */
    public static function offsetsThePartialDoesNotAllow(): iterable
    {
        $short = 'Resume offset %d exceeds remote partial size %d for ' . self::PARTIAL . '.';
        $long = 'Remote partial size 14 exceeds local file size 10 for ' . self::PARTIAL
            . '. Offset 0 uploads the file again.';
        $rows = [
            'offset 6, partial of 3 bytes' => [6, '012', \sprintf($short, 6, 3)],
            'offset at the local size, partial of 3 bytes' => [10, '012', \sprintf($short, 10, 3)],
            'offset 4, empty partial' => [4, '', \sprintf($short, 4, 0)],
            'offset 4, partial of 14 bytes' => [4, '0123456789zzzz', $long],
            'offset at the local size, partial of 14 bytes' => [10, '0123456789zzzz', $long],
        ];
        foreach ($rows as $name => [$offset, $partial, $message]) {
            yield $name => [$offset, $partial, $message, false];
            yield $name . ', size check on' => [$offset, $partial, $message, true];
        }
    }

    #[DataProvider('offsetsThePartialDoesNotAllow')]
    public function testRefusesAnOffsetThePartialDoesNotAllow(
        int $offset,
        string $partial,
        string $message,
        bool $sizeCheck,
    ): void {
        $local = $this->plant(self::CONTENT, $partial);
        $progress = new RecordingProgressListener();

        try {
            $this->client($sizeCheck)->resumeUpload($local, self::TARGET, $offset, $progress);
            self::fail('expected a ConfigurationException');
        } catch (ConfigurationException $e) {
            self::assertSame($message, $e->getMessage());
        }

        self::assertSame([], $this->renames);
        self::assertSame([], $this->unlinks);
        self::assertSame(['started', 'failed'], $progress->eventNames());
        self::assertSame($partial, $this->fixture->readRemote(self::PARTIAL));
        self::assertSame(self::PREVIOUS, $this->fixture->readRemote(self::TARGET));
    }

    /**
     * @return iterable<string, array{?int, string}>
     */
    public static function offsetsThePartialAllows(): iterable
    {
        yield "offset at the partial's end" => [4, '0123'];
        yield 'offset inside the partial' => [4, '0123xx'];
        yield 'offset inside a partial as long as the local file' => [4, '0123xxxxxx'];
        yield 'offset, partial and local size all equal' => [10, self::CONTENT];
        yield 'offset 0 onto a longer partial' => [0, '0123456789zzzz'];
        yield 'null offset, short partial' => [null, '012'];
        yield 'null offset, finished partial' => [null, self::CONTENT];
    }

    #[DataProvider('offsetsThePartialAllows')]
    public function testUploadsFromAnOffsetThePartialAllows(?int $offset, string $partial): void
    {
        $local = $this->plant(self::CONTENT, $partial);

        $this->client()->resumeUpload($local, self::TARGET, $offset);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::TARGET));
        self::assertSame(1, $this->sessions);
    }

    /**
     * @return iterable<string, array{?int}>
     */
    public static function explicitAndDetectedOffset(): iterable
    {
        yield 'explicit offset' => [4];
        yield 'null offset' => [null];
    }

    #[DataProvider('explicitAndDetectedOffset')]
    public function testASessionThatDropsAtTheStatOfTheOpenPartialIsRetried(?int $offset): void
    {
        $local = $this->plant(self::CONTENT, '0123');
        $this->dropTheFirstSessionAtFstat();

        $this->client()->resumeUpload($local, self::TARGET, $offset);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::TARGET));
        self::assertSame(2, $this->sessions);
    }

    #[DataProvider('explicitAndDetectedOffset')]
    public function testASessionThatDropsAtTheStatOfTheOpenPartialFailsTheCopyWithoutARetry(?int $offset): void
    {
        $local = $this->plant(self::CONTENT, '0123');
        $this->dropTheFirstSessionAtFstat();
        $client = $this->client(policy: new NoRetryPolicy());

        try {
            $client->resumeUpload($local, self::TARGET, $offset);
            self::fail('expected a TransferException');
        } catch (TransferException $e) {
            self::assertStringStartsWith('Failed to copy local stream', $e->getMessage());
        }

        self::assertSame('0123', $this->fixture->readRemote(self::PARTIAL));
    }

    public function testResumesOnALiveServerThatAnswersNoStatOfTheOpenPartial(): void
    {
        $local = $this->plant(self::CONTENT, '0123');
        FakeSftpStreamWrapper::$fstatFailures['ssh2.sftp://1' . self::PARTIAL] = true;

        $this->client()->resumeUpload($local, self::TARGET, 4);

        self::assertSame(self::CONTENT, $this->fixture->readRemote(self::TARGET));
        self::assertSame(1, $this->sessions);
    }

    /**
     * @return iterable<string, array{?int, bool, int}> offset, size check, the size `sftpStat` answers
     */
    public static function resumesOfAFileThatGrew(): iterable
    {
        yield 'explicit offset' => [4, false, 12];
        yield 'explicit offset, size check on' => [4, true, 14];
        yield 'null offset' => [null, false, 12];
    }

    #[DataProvider('resumesOfAFileThatGrew')]
    public function testReadsTheSizeOfAFileThatGrewPastPhpsStatCache(
        ?int $offset,
        bool $sizeCheck,
        int $statAnswer,
    ): void {
        $this->statAnswer = $statAnswer;
        $client = $this->client($sizeCheck);
        // Any `include` drops PHP's stat cache too, so one resume runs
        // first and no assertion sits between priming the cache and the
        // call: nothing is left to autoload there.
        $client->resumeUpload($this->plant(self::GROWN, '0123456789AB'), self::TARGET, $offset);
        $local = $this->plant(self::CONTENT, '0123456789AB');
        [$exit, $cached] = $this->rewriteBehindTheStatCache($local, self::GROWN);

        $client->resumeUpload($local, self::TARGET, $offset);

        self::assertSame(0, $exit);
        // The cache was still stale at the call: without that the test
        // could not fail.
        self::assertSame(10, $cached);
        self::assertSame(self::GROWN, $this->fixture->readRemote(self::TARGET));
    }

    /**
     * @return iterable<string, array{?int, string}> offset, message with a `%s` for the local path
     */
    public static function resumesOfAFileThatShrank(): iterable
    {
        yield 'explicit offset' => [
            4,
            'Remote partial size 12 exceeds local file size 10 for ' . self::PARTIAL
                . '. Offset 0 uploads the file again.',
        ];
        yield 'null offset' => [null, 'Resume offset 12 exceeds local file size 10 for %s.'];
    }

    #[DataProvider('resumesOfAFileThatShrank')]
    public function testReadsTheSizeOfAFileThatShrankPastPhpsStatCache(?int $offset, string $message): void
    {
        $this->statAnswer = 12;
        $client = $this->client();
        $client->resumeUpload($this->plant(self::GROWN, '0123456789AB'), self::TARGET, $offset);
        $local = $this->plant(self::GROWN, '0123456789AB');
        [$exit, $cached] = $this->rewriteBehindTheStatCache($local, self::CONTENT);

        try {
            $client->resumeUpload($local, self::TARGET, $offset);
            self::fail('expected a ConfigurationException');
        } catch (ConfigurationException $e) {
            self::assertSame(\sprintf($message, $local), $e->getMessage());
        }

        self::assertSame(0, $exit);
        self::assertSame(14, $cached);
        self::assertSame('0123456789AB', $this->fixture->readRemote(self::PARTIAL));
        self::assertSame(self::PREVIOUS, $this->fixture->readRemote(self::TARGET));
    }

    // ─── helpers ──────────────────────────────────────────────────────

    private function client(bool $sizeCheck = false, ?RetryPolicyInterface $policy = null): SftpClient
    {
        $client = new SftpClient($sizeCheck, $this->ssh2, $policy ?? new ExponentialBackoffRetryPolicy(5, 1, 1, 0.0));
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));

        return $client->connect('example.com');
    }

    private function uri(object $handle, string $path): string
    {
        return 'ssh2.sftp://' . $handle->id . $path;
    }

    /**
     * Puts a finished file at the destination, $partial beside it and
     * $content into the local file.
     *
     * @return string the path of the local file
     */
    private function plant(string $content, string $partial): string
    {
        $this->fixture->writeRemote(self::TARGET, self::PREVIOUS);
        $this->fixture->writeRemote(self::PARTIAL, $partial);
        $local = $this->fixture->rootDir . '/local.bin';
        file_put_contents($local, $content);

        return $local;
    }

    private function dropTheFirstSessionAtFstat(): void
    {
        FakeSftpStreamWrapper::$beforeCall = static function (string $call): void {
            if ($call === 'fstat') {
                FakeSftpStreamWrapper::$deadHandles[1] = true;
            }
        };
    }

    /**
     * Primes PHP's stat cache with the file's size, then has another
     * process replace the content, which the cache does not see.
     *
     * @return array{?int, int|false} that process's exit code, and the size PHP still reports
     */
    private function rewriteBehindTheStatCache(string $path, string $content): array
    {
        // PHP 8.2 keeps an earlier size cached through our own writes.
        clearstatcache();
        filesize($path);
        $process = proc_open(
            [\PHP_BINARY, '-r', 'file_put_contents($argv[1], $argv[2]);', '--', $path, $content],
            [],
            $pipes,
        );
        $exit = $process === false ? null : proc_close($process);

        return [$exit, filesize($path)];
    }
}

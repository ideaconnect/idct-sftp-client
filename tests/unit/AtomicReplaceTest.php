<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Checksum\RedownloadRemoteHasher;
use IDCT\Networking\Ssh\Checksum\RemoteHasherInterface;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DirectoryFailure;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\RemoteFilesystemException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Progress\ProgressListenerInterface;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\CapturingLogger;
use IDCT\Networking\Ssh\Tests\Support\RecordingProgressListener;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * Atomic uploads onto a path that already holds a file (#34), or gets one
 * while the upload runs (#64).
 *
 * The adapter double behaves like OpenSSH's sftp-server: a rename onto
 * an existing target is refused, any other rename moves the entry in
 * the fixture directory, and stat reports the entry's real size and
 * mode. The client runs with a retry policy that would retry a
 * retryable failure five times, so a test that sees one attempt proves
 * that the failure was not retried.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(RedownloadRemoteHasher::class)]
#[UsesClass(ExponentialBackoffRetryPolicy::class)]
#[UsesClass(ConflictPolicy::class)]
#[UsesClass(DirectoryFailure::class)]
#[UsesClass(SymlinkPolicy::class)]
#[UsesClass(UploadResult::class)]
#[UsesClass(RemoteFilesystemException::class)]
#[UsesClass(TransferException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
final class AtomicReplaceTest extends TestCase
{
    private const FINAL = '/uploads/dest.bin';

    private const PARTIAL = '/^\/uploads\/\.dest\.bin\.(partial-[0-9a-f]{8}|resume)$/';

    private const BACKUP = '/^\.dest\.bin\.backup-[0-9a-f]{8}$/';

    private SftpFixture $fixture;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /**
     * Renames the double refuses on top of the OpenSSH rule.
     *
     * @var list<\Closure(string, string): bool>
     */
    private array $refusals = [];

    /** @var (\Closure(string): bool)|null replaces the default unlink */
    private ?\Closure $unlink = null;

    /** @var list<array{string, string}> every rename the client asked for */
    private array $renames = [];

    /** @var (\Closure(string): void)|null gets the target of the first rename, before the double answers it */
    private ?\Closure $atFirstRename = null;

    /** @var list<string> every path the client stat()ed */
    private array $stats = [];

    /** bytes the double adds to every size it reports */
    private int $sizeError = 0;

    private bool $serverRefusesRealpath = false;

    protected function setUp(): void
    {
        $this->fixture = new SftpFixture();
        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $this->ssh2->method('connect')->willReturn(new \stdClass());
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn(new \stdClass());
        // '/' says that the session is alive.
        $this->ssh2->method('sftpRealpath')->willReturnCallback(
            fn(): string|false => $this->serverRefusesRealpath ? false : '/',
        );
        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            static fn(mixed $h, string $p): string => 'ssh2.sftp://1/' . ltrim($p, '/'),
        );
        $this->ssh2->method('sftpStat')->willReturnCallback(function (mixed $h, string $p): array|false {
            $this->stats[] = $p;
            $abs = $this->abs($p);
            clearstatcache(true, $abs);
            $st = @stat($abs);

            return $st === false ? false : ['size' => $st['size'] + $this->sizeError, 'mode' => $st['mode']];
        });
        $this->ssh2->method('sftpRename')->willReturnCallback(function (mixed $h, string $from, string $to): bool {
            $this->renames[] = [$from, $to];
            if ($this->atFirstRename !== null) {
                [$then, $this->atFirstRename] = [$this->atFirstRename, null];
                $then($to);
            }
            foreach ($this->refusals as $refuse) {
                if ($refuse($from, $to)) {
                    return false;
                }
            }
            $fromAbs = $this->abs($from);
            $toAbs = $this->abs($to);
            if (! file_exists($fromAbs) || file_exists($toAbs)) {
                return false;
            }

            return rename($fromAbs, $toAbs);
        });
        $this->ssh2->method('sftpUnlink')->willReturnCallback(function (mixed $h, string $p): bool {
            if ($this->unlink !== null) {
                return ($this->unlink)($p);
            }
            $abs = $this->abs($p);

            return is_file($abs) && unlink($abs);
        });
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function uploadMethods(): iterable
    {
        yield 'upload()' => ['upload'];
        yield 'uploadStream()' => ['uploadStream'];
        yield 'resumeUpload()' => ['resumeUpload'];
    }

    #[DataProvider('uploadMethods')]
    public function testReplacesAnExistingFileWithoutLeavingAHiddenSibling(string $method): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $progress = new RecordingProgressListener();

        $this->send($method, 'NEW-CONTENT', $progress);

        self::assertSame('NEW-CONTENT', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
        self::assertSame(1, $this->attempts($progress));
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function regularFileModes(): iterable
    {
        yield '0600' => [0o600];
        yield '0644' => [0o644];
        yield '0755' => [0o755];
        yield '0777' => [0o777];
    }

    #[DataProvider('regularFileModes')]
    public function testReplacesARegularFileWhateverItsPermissionBits(int $mode): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        chmod($this->abs(self::FINAL), $mode);

        $this->send('upload', 'NEW-CONTENT');

        self::assertSame('NEW-CONTENT', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
    }

    #[DataProvider('uploadMethods')]
    public function testANewPathCostsOneRenameAndNoStatOfTheDestination(string $method): void
    {
        $this->send($method, 'FRESH');

        self::assertSame('FRESH', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
        self::assertCount(1, $this->renames);
        self::assertNotContains(self::FINAL, $this->stats);
    }

    #[DataProvider('uploadMethods')]
    public function testRestoresTheOriginalWhenTheSecondRenameIsRefused(string $method): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $this->refuse(self::PARTIAL, self::FINAL);
        $progress = new RecordingProgressListener();

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', $progress);

        self::assertStringContainsString(
            'rename of partial ' . $this->partialRenamedFrom() . ' failed',
            $error->getMessage(),
        );
        self::assertStringContainsString('the original was restored', $error->getMessage());
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
        self::assertSame($this->leftAfterAFailure($method, 'NEW-CONTENT'), $this->hiddenEntries());
        self::assertSame(1, $this->attempts($progress));
    }

    #[DataProvider('uploadMethods')]
    public function testLeavesTheOriginalInOneBackupWhenTheRestoreIsRefusedToo(string $method): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $this->refuse(self::PARTIAL, self::FINAL);
        $this->refuse('/^\/uploads\/\.dest\.bin\.backup-[0-9a-f]{8}$/', self::FINAL);
        $progress = new RecordingProgressListener();

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', $progress);

        self::assertFalse($this->fixture->remoteExists(self::FINAL));
        $backups = array_values(array_filter(
            $this->entries(),
            static fn(string $name): bool => preg_match(self::BACKUP, $name) === 1,
        ));
        self::assertCount(1, $backups);
        self::assertSame('OLD', $this->fixture->readRemote('/uploads/' . $backups[0]));
        self::assertStringContainsString('the original is at /uploads/' . $backups[0], $error->getMessage());
        self::assertStringContainsString(
            'rename of partial ' . $this->partialRenamedFrom() . ' failed',
            $error->getMessage(),
        );
        self::assertSame(
            $this->leftAfterAFailure($method, 'NEW-CONTENT', $backups[0]),
            $this->hiddenEntries(),
        );
        self::assertSame(1, $this->attempts($progress));
    }

    #[DataProvider('uploadMethods')]
    public function testNeverMovesADirectoryAtTheDestination(string $method): void
    {
        $this->fixture->writeRemote(self::FINAL . '/keep.txt', 'KEEP');
        $progress = new RecordingProgressListener();

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', $progress);

        self::assertStringContainsString('not a regular file', $error->getMessage());
        self::assertDirectoryExists($this->abs(self::FINAL));
        self::assertSame(['.', '..', 'keep.txt'], scandir($this->abs(self::FINAL)));
        self::assertSame('KEEP', $this->fixture->readRemote(self::FINAL . '/keep.txt'));
        self::assertSame($this->leftAfterAFailure($method, 'NEW-CONTENT'), $this->hiddenEntries());
        self::assertSame(1, $this->attempts($progress));
    }

    #[DataProvider('uploadMethods')]
    public function testDoesNotRetryARefusedRenameOntoAMissingDestination(string $method): void
    {
        $this->refuse(self::PARTIAL, self::FINAL);
        $progress = new RecordingProgressListener();

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', $progress);

        self::assertStringContainsString('the destination does not exist', $error->getMessage());
        self::assertStringContainsString(
            'rename of partial ' . $this->partialRenamedFrom() . ' failed',
            $error->getMessage(),
        );
        self::assertFalse($this->fixture->remoteExists(self::FINAL));
        self::assertSame($this->leftAfterAFailure($method, 'NEW-CONTENT'), $this->hiddenEntries());
        self::assertSame(1, $this->attempts($progress));
    }

    #[DataProvider('uploadMethods')]
    public function testChangesNothingWhenTheExistingFileCannotBeMovedAside(string $method): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $this->refusals[] = static fn(string $from, string $to): bool => $from === self::FINAL;
        $progress = new RecordingProgressListener();

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', $progress);

        self::assertStringContainsString('nothing was replaced', $error->getMessage());
        self::assertStringContainsString(
            'rename of partial ' . $this->partialRenamedFrom() . ' failed',
            $error->getMessage(),
        );
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
        self::assertSame($this->leftAfterAFailure($method, 'NEW-CONTENT'), $this->hiddenEntries());
        self::assertSame(1, $this->attempts($progress));
    }

    // ─── a refusal stays a refusal (#106) ──────────────────────────────

    #[DataProvider('uploadMethods')]
    public function testCloseDuringARefusedMoveAsideDoesNotMakeItADrop(string $method): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $client = $this->client();
        $this->closeAndRefuse(2, $client);

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertStringContainsString('nothing was replaced', $error->getMessage());
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
    }

    #[DataProvider('uploadMethods')]
    public function testCloseDuringARefusedRenameIntoPlaceStillRestoresTheOriginal(string $method): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $client = $this->client();
        $this->closeAndRefuse(3, $client);

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertStringContainsString('the original was restored', $error->getMessage());
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
    }

    public function testRestoresTheOriginalOnAServerThatRefusesRealpath(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $this->refuse(self::PARTIAL, self::FINAL);
        $client = $this->client();
        $this->serverRefusesRealpath = true;

        $error = $this->sendExpectingFailure('upload', 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertStringContainsString('the original was restored', $error->getMessage());
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function backupCleanupFailures(): iterable
    {
        foreach (self::uploadMethods() as $name => [$method]) {
            yield $name . ', unlink refused' => [$method, false];
            yield $name . ', unlink throws' => [$method, true];
        }
    }

    #[DataProvider('backupCleanupFailures')]
    public function testSucceedsAndWarnsWhenTheBackupCannotBeDeleted(string $method, bool $throws): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $this->unlink = static function (string $path) use ($throws): bool {
            if ($throws) {
                throw new \RuntimeException('peer gone');
            }

            return false;
        };
        $logger = new CapturingLogger();
        $progress = new RecordingProgressListener();

        $this->send($method, 'NEW-CONTENT', $progress, $logger);

        self::assertSame('NEW-CONTENT', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['completed'], array_slice($progress->eventNames(), -1));
        self::assertSame(1, $this->attempts($progress));
        $hidden = $this->hiddenEntries();
        self::assertCount(1, $hidden);
        self::assertMatchesRegularExpression(self::BACKUP, $hidden[0]);
        self::assertSame('OLD', $this->fixture->readRemote('/uploads/' . $hidden[0]));

        $warnings = array_values(array_filter(
            $logger->at('warning'),
            static fn(array $r): bool => $r['message'] === 'SFTP backup cleanup failed',
        ));
        self::assertCount(1, $warnings);
        self::assertSame('/uploads/' . $hidden[0], $warnings[0]['context']['backup']);
        self::assertSame(self::FINAL, $warnings[0]['context']['remote']);
        self::assertSame(
            $throws ? 'peer gone' : 'the server refused to delete it',
            $warnings[0]['context']['reason'],
        );
    }

    public function testUploadDirectoryWithTheDefaultOverwriteReplacesExistingFiles(): void
    {
        $this->fixture->writeRemote('/uploads/tree/a.txt', 'OLD');
        $local = $this->fixture->rootDir . '/local-tree';
        mkdir($local);
        file_put_contents($local . '/a.txt', 'NEW');
        file_put_contents($local . '/b.txt', 'BB');

        $result = $this->client()->uploadDirectory($local, '/uploads/tree');

        self::assertSame(2, $result->filesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame('NEW', $this->fixture->readRemote('/uploads/tree/a.txt'));
        self::assertSame('BB', $this->fixture->readRemote('/uploads/tree/b.txt'));
        $names = scandir($this->abs('/uploads/tree'));
        self::assertNotFalse($names);
        sort($names);
        self::assertSame(['.', '..', 'a.txt', 'b.txt'], $names);
    }

    /**
     * When another client creates its file (at the first `progress` of our
     * upload, or at the rename that ends it) and `bestEffort`.
     *
     * @return iterable<string, array{string, bool}>
     */
    public static function lateFiles(): iterable
    {
        foreach (['during the copy' => 'progress', 'at the rename' => 'rename'] as $name => $when) {
            yield $name => [$when, false];
            yield $name . ', best effort' => [$when, true];
        }
    }

    #[DataProvider('lateFiles')]
    public function testUploadDirectorySkipKeepsAFileThatAppearsDuringItsUpload(string $when, bool $bestEffort): void
    {
        $local = $this->localTree('dest.bin');
        $events = new RecordingProgressListener();

        $result = $this->client()->uploadDirectory(
            $local,
            '/uploads',
            progress: $this->appearing($when, $this->otherClientWrites(...), $events),
            onConflict: ConflictPolicy::Skip,
            bestEffort: $bestEffort,
        );

        self::assertSame([$local . '/dest.bin'], $result->skipped);
        self::assertSame([], $result->failures);
        self::assertSame(0, $result->filesTransferred);
        self::assertSame(0, $result->bytesTransferred);
        $this->assertTheOtherFileWasKept($events);
    }

    #[DataProvider('lateFiles')]
    public function testUploadDirectoryFailRefusesAFileThatAppearsDuringItsUpload(string $when, bool $bestEffort): void
    {
        $local = $this->localTree('dest.bin');
        $events = new RecordingProgressListener();
        $listener = $this->appearing($when, $this->otherClientWrites(...), $events);
        $upload = fn(): UploadResult => $this->client()->uploadDirectory(
            $local,
            '/uploads',
            progress: $listener,
            onConflict: ConflictPolicy::Fail,
            bestEffort: $bestEffort,
        );
        $message = 'uploadDirectory(): refusing to overwrite existing remote file ' . self::FINAL
            . ' (ConflictPolicy::Fail)';

        if ($bestEffort) {
            $result = $upload();
            self::assertEquals(
                [new DirectoryFailure($local . '/dest.bin', $message, RemoteFilesystemException::class)],
                $result->failures,
            );
            self::assertSame([], $result->skipped);
            self::assertSame(0, $result->filesTransferred);
            self::assertSame(0, $result->bytesTransferred);
        } else {
            try {
                $upload();
                self::fail('expected a RemoteFilesystemException');
            } catch (RemoteFilesystemException $e) {
                self::assertSame($message, $e->getMessage());
            }
        }
        $this->assertTheOtherFileWasKept($events);
    }

    #[DataProvider('lateFiles')]
    public function testUploadDirectoryOverwriteReplacesAFileThatAppearsDuringItsUpload(
        string $when,
        bool $bestEffort,
    ): void {
        $local = $this->localTree('dest.bin');
        $events = new RecordingProgressListener();

        $result = $this->client()->uploadDirectory(
            $local,
            '/uploads',
            progress: $this->appearing($when, $this->otherClientWrites(...), $events),
            bestEffort: $bestEffort,
        );

        self::assertSame(1, $result->filesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame('OURS', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
        self::assertSame(['started', 'progress', 'completed'], $events->eventNames());
    }

    public function testUploadDirectorySkipSendsTheOtherFilesAfterALateOne(): void
    {
        $names = ['1.txt', '2.txt', '3.txt'];
        $local = $this->localTree(...$names);
        // Whichever file is met first: the target of the first rename.
        $this->atFirstRename = fn(string $to) => $this->fixture->writeRemote($to, 'OTHER');

        $result = $this->client()->uploadDirectory($local, '/uploads', onConflict: ConflictPolicy::Skip);

        $late = basename($this->renames[0][1]);
        self::assertSame([$local . '/' . $late], $result->skipped);
        self::assertSame(2, $result->filesTransferred);
        foreach ($names as $name) {
            self::assertSame($name === $late ? 'OTHER' : 'OURS', $this->fixture->readRemote('/uploads/' . $name));
        }
        self::assertSame([], $this->hiddenEntries());
    }

    /**
     * @return iterable<string, array{ConflictPolicy, string}>
     */
    public static function lateDirectories(): iterable
    {
        foreach ([ConflictPolicy::Skip, ConflictPolicy::Fail] as $policy) {
            yield $policy->name . ', during the copy' => [$policy, 'progress'];
            yield $policy->name . ', at the rename' => [$policy, 'rename'];
        }
    }

    #[DataProvider('lateDirectories')]
    public function testUploadDirectoryTakesADirectoryThatAppearsForAConflict(
        ConflictPolicy $onConflict,
        string $when,
    ): void {
        $local = $this->localTree('dest.bin');
        $listener = $this->appearing(
            $when,
            fn() => $this->fixture->writeRemote(self::FINAL . '/keep.txt', 'KEEP'),
            new RecordingProgressListener(),
        );

        try {
            $result = $this->client()->uploadDirectory(
                $local,
                '/uploads',
                progress: $listener,
                onConflict: $onConflict,
            );
            self::assertSame(ConflictPolicy::Skip, $onConflict);
            self::assertSame([$local . '/dest.bin'], $result->skipped);
        } catch (RemoteFilesystemException $e) {
            self::assertSame(ConflictPolicy::Fail, $onConflict);
            self::assertStringContainsString('refusing to overwrite', $e->getMessage());
        }

        self::assertSame(['.', '..', 'keep.txt'], scandir($this->abs(self::FINAL)));
        self::assertSame('KEEP', $this->fixture->readRemote(self::FINAL . '/keep.txt'));
        self::assertSame([], $this->hiddenEntries());
        self::assertCount(1, $this->renames);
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
    public function testUploadDirectoryReportsARefusedRenameOntoAMissingDestination(ConflictPolicy $onConflict): void
    {
        $local = $this->localTree('dest.bin');
        $this->refuse(self::PARTIAL, self::FINAL);

        $this->expectException(TransferException::class);
        $this->expectExceptionMessage('the destination does not exist');
        $this->client()->uploadDirectory($local, '/uploads', onConflict: $onConflict);
    }

    #[DataProvider('policiesThatKeep')]
    public function testUploadDirectoryPassesOnARemoteFilesystemExceptionOfTheHasher(ConflictPolicy $onConflict): void
    {
        $local = $this->localTree('dest.bin');
        $thrown = new RemoteFilesystemException('the hasher says no');
        $client = $this->client()->setRemoteHasher($this->hasher(static fn(): string => throw $thrown));

        try {
            $client->uploadDirectory($local, '/uploads', onConflict: $onConflict);
            self::fail('expected a RemoteFilesystemException');
        } catch (RemoteFilesystemException $e) {
            self::assertSame($thrown, $e);
        }
    }

    public function testUploadDirectorySkipReportsALateFileOnceToAListenerThatThrows(): void
    {
        $local = $this->localTree('dest.bin');
        $this->atFirstRename = $this->otherClientWrites(...);
        $listener = new class implements ProgressListenerInterface {
            public int $failures = 0;

            public function started(string $operation, ?int $totalBytes): void {}

            public function progress(int $bytesDone): void {}

            public function completed(int $bytesDone): void {}

            public function failed(\Throwable $e): void
            {
                ++$this->failures;

                throw new \DomainException('the listener broke');
            }
        };

        try {
            $this->client()->uploadDirectory($local, '/uploads', progress: $listener, onConflict: ConflictPolicy::Skip);
            self::fail('expected the exception of the listener');
        } catch (\DomainException $e) {
            self::assertSame('the listener broke', $e->getMessage());
        }

        self::assertSame(1, $listener->failures);
        self::assertSame([], $this->hiddenEntries());
    }

    #[DataProvider('policiesThatKeep')]
    public function testUploadDirectoryDoesNotHashAFileThatAppeared(ConflictPolicy $onConflict): void
    {
        $local = $this->localTree('dest.bin');
        $this->atFirstRename = $this->otherClientWrites(...);
        $asked = [];
        $client = $this->client()->setRemoteHasher($this->hasher(
            static function (SftpClient $client, string $path) use (&$asked): string {
                $asked[] = $path;

                return hash('sha256', 'OURS');
            },
        ));

        $client->uploadDirectory($local, '/uploads', onConflict: $onConflict, bestEffort: true);

        self::assertCount(1, $asked);
        self::assertNotSame(self::FINAL, $asked[0]);
        self::assertSame('OTHER', $this->fixture->readRemote(self::FINAL));
    }

    // ─── a remote hasher compares before the file is moved (#83) ───────

    /**
     * @return iterable<string, array{string}>
     */
    public static function checkedMethods(): iterable
    {
        yield 'upload()' => ['upload'];
        yield 'resumeUpload()' => ['resumeUpload'];
    }

    /**
     * The method, and what the destination holds before the call (false:
     * nothing is there).
     *
     * @return iterable<string, array{string, string|false}>
     */
    public static function checkedUploads(): iterable
    {
        foreach (self::checkedMethods() as $name => [$method]) {
            yield $name . ' onto an existing file' => [$method, 'OLD'];
            yield $name . ' onto a new path' => [$method, false];
        }
    }

    #[DataProvider('checkedUploads')]
    public function testAChecksumMismatchLeavesTheDestinationAsItWas(string $method, string|false $before): void
    {
        if ($before !== false) {
            $this->fixture->writeRemote(self::FINAL, $before);
        }
        $progress = new RecordingProgressListener();
        $client = $this->client()->setRemoteHasher($this->hasher(static fn(): string => str_repeat('0', 64)));

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', $progress, $client);

        self::assertStringStartsWith('Checksum mismatch (sha256) for ' . self::FINAL . ': ', $error->getMessage());
        self::assertSame($before, $this->fixture->readRemote(self::FINAL));
        self::assertSame($before === false ? [] : ['dest.bin'], $this->entries());
        self::assertSame(['started', 'progress', 'failed'], $progress->eventNames());
    }

    #[DataProvider('checkedUploads')]
    public function testAsksTheHasherAboutThePartialBeforeTheDestinationChanges(
        string $method,
        string|false $before,
    ): void {
        if ($before !== false) {
            $this->fixture->writeRemote(self::FINAL, $before);
        }
        $asked = [];
        $client = $this->client()->setRemoteHasher($this->hasher(
            function (SftpClient $client, string $path) use (&$asked): string {
                $asked[] = [$path, $this->fixture->readRemote(self::FINAL)];

                return $this->digestOf($path);
            },
        ));

        $this->send($method, 'NEW-CONTENT', client: $client);

        self::assertCount(1, $asked);
        self::assertMatchesRegularExpression(self::PARTIAL, $asked[0][0]);
        self::assertSame($before, $asked[0][1]);
        self::assertSame('NEW-CONTENT', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function bestEffortModes(): iterable
    {
        yield 'stopping at the first failure' => [false];
        yield 'best effort' => [true];
    }

    #[DataProvider('bestEffortModes')]
    public function testUploadDirectoryNeverPlacesAFileThatFailsItsChecksum(bool $bestEffort): void
    {
        $local = $this->localTree('good.txt', 'bad.txt');
        $this->fixture->writeRemote('/uploads/good.txt', 'OLD');
        $this->fixture->writeRemote('/uploads/bad.txt', 'OLD');
        $client = $this->client()->setRemoteHasher($this->hasher(
            fn(SftpClient $client, string $path): string => str_contains($path, 'bad.txt')
                ? str_repeat('0', 64)
                : $this->digestOf($path),
        ));

        try {
            $result = $client->uploadDirectory($local, '/uploads', bestEffort: $bestEffort);
            self::assertTrue($bestEffort, 'expected a TransferException');
            self::assertSame(1, $result->filesTransferred);
            self::assertCount(1, $result->failures);
            self::assertSame($local . '/bad.txt', $result->failures[0]->path);
            self::assertStringStartsWith('Checksum mismatch', $result->failures[0]->reason);
            self::assertSame('OURS', $this->fixture->readRemote('/uploads/good.txt'));
        } catch (TransferException $e) {
            self::assertFalse($bestEffort, $e->getMessage());
            self::assertStringStartsWith('Checksum mismatch', $e->getMessage());
        }

        self::assertSame('OLD', $this->fixture->readRemote('/uploads/bad.txt'));
        self::assertSame(['bad.txt', 'good.txt'], $this->entries());
    }

    public function testWithAtomicUploadsOffUploadChecksTheDestinationItself(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $asked = [];
        $client = $this->client()->disableAtomicUploads()->setRemoteHasher($this->hasher(
            static function (SftpClient $client, string $path) use (&$asked): string {
                $asked[] = $path;

                return str_repeat('0', 64);
            },
        ));

        $error = $this->sendExpectingFailure('upload', 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertStringStartsWith('Checksum mismatch', $error->getMessage());
        self::assertSame([self::FINAL], $asked);
        self::assertSame('NEW-CONTENT', $this->fixture->readRemote(self::FINAL));
    }

    public function testWithAtomicUploadsOffResumeUploadStillChecksBeforeItMovesItsPartial(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $client = $this->client()->disableAtomicUploads()
            ->setRemoteHasher($this->hasher(static fn(): string => str_repeat('0', 64)));

        $this->sendExpectingFailure('resumeUpload', 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
    }

    /**
     * @return iterable<string, array{?int}>
     */
    public static function offsetsOntoAStalePartial(): iterable
    {
        yield 'null offset' => [null];
        yield 'explicit offset' => [4];
    }

    /** The partial of an older version of the local file: appending to it cannot repair it. */
    #[DataProvider('offsetsOntoAStalePartial')]
    public function testResumeUploadDeletesAPartialThatFailsItsChecksum(?int $offset): void
    {
        $this->fixture->writeRemote(self::FINAL, 'GOOD-OLD');
        $this->fixture->writeRemote('/uploads/.dest.bin.resume', 'QQQQ');
        $local = $this->fixture->rootDir . '/local.txt';
        file_put_contents($local, 'NEW content');
        $client = $this->client()->setRemoteHasher(new RedownloadRemoteHasher());

        try {
            $client->resumeUpload($local, self::FINAL, $offset);
            self::fail('expected a checksum mismatch');
        } catch (TransferException $e) {
            self::assertStringStartsWith('Checksum mismatch', $e->getMessage());
        }
        self::assertSame('GOOD-OLD', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());

        $client->resumeUpload($local, self::FINAL);

        self::assertSame('NEW content', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
    }

    public function testResumeUploadKeepsItsPartialWhenTheHasherFails(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        // Worded like a mismatch: the message must not decide what happens.
        $failure = new TransferException('Checksum service is unavailable');
        $client = $this->client()->setRemoteHasher($this->hasherThatFailsOnce($failure));

        $error = $this->sendExpectingFailure('resumeUpload', 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertSame($failure, $error);
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
        self::assertSame($this->leftAfterAFailure('resumeUpload', 'NEW-CONTENT'), $this->hiddenEntries());

        $next = new RecordingProgressListener();
        $this->send('resumeUpload', 'NEW-CONTENT', $next, client: $client);

        self::assertSame(['started', 'completed'], $next->eventNames());
        self::assertSame('NEW-CONTENT', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
    }

    public function testResumeUploadKeepsItsPartialWhenTheAlgorithmIsUnknown(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $client = $this->client()->setRemoteHasher(new RedownloadRemoteHasher('no-such-algorithm'));

        $error = $this->sendExpectingFailure('resumeUpload', 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertStringContainsString('is not supported', $error->getMessage());
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
        self::assertSame($this->leftAfterAFailure('resumeUpload', 'NEW-CONTENT'), $this->hiddenEntries());
    }

    public function testResumeUploadAsksAgainAfterARetriedHasherFailure(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $this->fixture->writeRemote('/uploads/.dest.bin.resume', 'NEW-');
        $local = $this->fixture->rootDir . '/local.txt';
        file_put_contents($local, 'NEW-CONTENT');
        $client = $this->client()->setRemoteHasher($this->hasherThatFailsOnce(
            new TransferException('Failed to copy the file to hash it'),
            $asked,
        ));

        $client->resumeUpload($local, self::FINAL, 4);

        self::assertSame(2, $asked);
        self::assertSame('NEW-CONTENT', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
    }

    public function testUploadLeavesTheDestinationAloneWhenTheHasherFails(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OLD');
        $failure = new TransferException('The hasher is unavailable');
        $progress = new RecordingProgressListener();
        $client = $this->client()->setRemoteHasher($this->hasher(static fn(): string => throw $failure));

        $error = $this->sendExpectingFailure('upload', 'NEW-CONTENT', $progress, $client);

        self::assertSame($failure, $error);
        self::assertSame('OLD', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
        self::assertSame(['started', 'progress', 'failed'], $progress->eventNames());
    }

    #[DataProvider('policiesThatKeep')]
    public function testUploadDirectoryRetriesAFailedHashWithoutMeetingItsOwnFile(ConflictPolicy $onConflict): void
    {
        $local = $this->localTree('dest.bin');
        $client = $this->client()->setRemoteHasher($this->hasherThatFailsOnce(
            new TransferException('Failed to copy the file to hash it'),
            $asked,
        ));

        $result = $client->uploadDirectory($local, '/uploads', onConflict: $onConflict);

        self::assertSame(2, $asked);
        self::assertSame(1, $result->filesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame([], $result->failures);
        self::assertSame('OURS', $this->fixture->readRemote(self::FINAL));
        self::assertSame(['dest.bin'], $this->entries());
    }

    #[DataProvider('checkedMethods')]
    public function testAWrongSizeIsReportedWithoutAskingTheHasher(string $method): void
    {
        $this->sizeError = 1;
        $asked = 0;
        $client = $this->client()->enableFileSizeVerification()->setRemoteHasher($this->hasher(
            static function () use (&$asked): string {
                ++$asked;

                return '';
            },
        ));

        $error = $this->sendExpectingFailure($method, 'NEW-CONTENT', new RecordingProgressListener(), $client);

        self::assertStringStartsWith('File size mismatch', $error->getMessage());
        self::assertSame(0, $asked);
    }

    // ─── helpers ───────────────────────────────────────────────────────

    /** A local directory whose files hold `OURS`, and an empty /uploads on the server. */
    private function localTree(string ...$names): string
    {
        $local = $this->fixture->rootDir . '/local-tree';
        mkdir($local);
        mkdir($this->abs('/uploads'));
        foreach ($names as $name) {
            file_put_contents($local . '/' . $name, 'OURS');
        }

        return $local;
    }

    private function otherClientWrites(): void
    {
        $this->fixture->writeRemote(self::FINAL, 'OTHER');
    }

    /**
     * A listener that records into `$events`, with `$appear` run at the first
     * `progress` or, for `rename`, by the double at the first rename.
     *
     * @param \Closure(): void $appear
     */
    private function appearing(
        string $when,
        \Closure $appear,
        RecordingProgressListener $events,
    ): ProgressListenerInterface {
        if ($when === 'rename') {
            $this->atFirstRename = $appear;

            return $events;
        }

        return new class ($events, $appear) implements ProgressListenerInterface {
            public function __construct(
                private readonly RecordingProgressListener $events,
                private ?\Closure $appear,
            ) {}

            public function started(string $operation, ?int $totalBytes): void
            {
                $this->events->started($operation, $totalBytes);
            }

            public function progress(int $bytesDone): void
            {
                $this->events->progress($bytesDone);
                if ($this->appear !== null) {
                    ($this->appear)();
                    $this->appear = null;
                }
            }

            public function completed(int $bytesDone): void
            {
                $this->events->completed($bytesDone);
            }

            public function failed(\Throwable $e): void
            {
                $this->events->failed($e);
            }
        };
    }

    private function assertTheOtherFileWasKept(RecordingProgressListener $events): void
    {
        self::assertSame('OTHER', $this->fixture->readRemote(self::FINAL));
        self::assertSame([], $this->hiddenEntries());
        self::assertCount(1, $this->renames);
        self::assertSame(['started', 'progress', 'failed'], $events->eventNames());
        $reason = $events->events[2]['args'][0];
        self::assertInstanceOf(RemoteFilesystemException::class, $reason);
        self::assertStringContainsString(
            'into place at ' . self::FINAL . ': the destination exists',
            $reason->getMessage(),
        );
    }

    /** @param \Closure(SftpClient, string): string $digest */
    private function hasher(\Closure $digest): RemoteHasherInterface
    {
        return new class ($digest) implements RemoteHasherInterface {
            public function __construct(private readonly \Closure $digest) {}

            public function algorithm(): string
            {
                return 'sha256';
            }

            public function hash(SftpClient $client, string $remotePath): string
            {
                return ($this->digest)($client, $remotePath);
            }
        };
    }

    /** A hasher that throws `$failure` when first asked and answers with the file's digest after that. */
    private function hasherThatFailsOnce(TransferException $failure, ?int &$asked = null): RemoteHasherInterface
    {
        $asked = 0;

        return $this->hasher(function (SftpClient $client, string $path) use ($failure, &$asked): string {
            if (++$asked === 1) {
                throw $failure;
            }

            return $this->digestOf($path);
        });
    }

    private function digestOf(string $remotePath): string
    {
        return hash('sha256', (string) $this->fixture->readRemote($remotePath));
    }

    /** Refuse every rename of a source matching `$source` onto `$target`. */
    private function refuse(string $source, string $target): void
    {
        $this->refusals[] = static fn(string $from, string $to): bool => $to === $target
            && preg_match($source, $from) === 1;
    }

    /**
     * The `$nth` rename is refused, and a signal handler calls close() while
     * it is under way: the client has no session left to ask, but the handle
     * the rename went over still answers.
     */
    private function closeAndRefuse(int $nth, SftpClient $client): void
    {
        $this->refusals[] = function () use ($nth, $client): bool {
            if (\count($this->renames) !== $nth) {
                return false;
            }
            $client->close();

            return true;
        };
    }

    /**
     * The hidden entries a failed call leaves next to the destination
     * (sorted): `upload()` and `uploadStream()` delete their partial,
     * `resumeUpload()` keeps it whole for the next call.
     *
     * @return list<string>
     */
    private function leftAfterAFailure(string $method, string $content, ?string $backup = null): array
    {
        $hidden = $backup === null ? [] : [$backup];
        if ($method === 'resumeUpload') {
            self::assertSame($content, $this->fixture->readRemote('/uploads/.dest.bin.resume'));
            $hidden[] = '.dest.bin.resume';
        }
        sort($hidden);

        return $hidden;
    }

    /** The one partial the call renamed from: a second one would mean a second transfer. */
    private function partialRenamedFrom(): string
    {
        $partials = array_values(array_unique(array_filter(
            array_column($this->renames, 0),
            static fn(string $from): bool => preg_match(self::PARTIAL, $from) === 1,
        )));
        self::assertCount(1, $partials);

        return $partials[0];
    }

    private function send(
        string $method,
        string $content,
        ?RecordingProgressListener $progress = null,
        ?CapturingLogger $logger = null,
        ?SftpClient $client = null,
    ): void {
        $client ??= $this->client();
        if ($logger !== null) {
            $client->setLogger($logger);
        }

        if ($method === 'uploadStream') {
            $stream = fopen('php://memory', 'r+b');
            self::assertNotFalse($stream);
            fwrite($stream, $content);
            rewind($stream);

            try {
                $client->uploadStream($stream, self::FINAL, progress: $progress);
            } finally {
                fclose($stream);
            }

            return;
        }

        $local = $this->fixture->rootDir . '/local-' . bin2hex(random_bytes(4)) . '.txt';
        file_put_contents($local, $content);
        if ($method === 'upload') {
            $client->upload($local, self::FINAL, $progress);
        } else {
            $client->resumeUpload($local, self::FINAL, progress: $progress);
        }
    }

    private function sendExpectingFailure(
        string $method,
        string $content,
        RecordingProgressListener $progress,
        ?SftpClient $client = null,
    ): TransferException {
        try {
            $this->send($method, $content, $progress, client: $client);
        } catch (TransferException $e) {
            return $e;
        }

        self::fail('expected a TransferException');
    }

    private function client(): SftpClient
    {
        $client = new SftpClient(false, $this->ssh2, new ExponentialBackoffRetryPolicy(5, 1, 1, 0.0));
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $client->connect('example.com');

        return $client;
    }

    /** Attempts the retry loop made: each one starts a new transfer. */
    private function attempts(RecordingProgressListener $progress): int
    {
        return \count(array_filter($progress->eventNames(), static fn(string $e): bool => $e === 'started'));
    }

    /** @return list<string> */
    private function entries(): array
    {
        $names = scandir($this->abs('/uploads'));
        self::assertNotFalse($names);
        $names = array_values(array_diff($names, ['.', '..']));
        sort($names);

        return $names;
    }

    /** @return list<string> */
    private function hiddenEntries(): array
    {
        return array_values(array_filter($this->entries(), static fn(string $n): bool => str_starts_with($n, '.')));
    }

    private function abs(string $remote): string
    {
        return $this->fixture->rootDir . '/' . ltrim($remote, '/');
    }
}

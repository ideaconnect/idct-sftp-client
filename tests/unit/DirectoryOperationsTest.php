<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Directory\DirectoryFailure;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\EntryType;
use IDCT\Networking\Ssh\Directory\RemoteEntry;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\InvalidPathException;
use IDCT\Networking\Ssh\Exception\RemoteFilesystemException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Progress\ProgressListenerInterface;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\CapturingLogger;
use IDCT\Networking\Ssh\Tests\Support\FakeSftpStreamWrapper;
use IDCT\Networking\Ssh\Tests\Support\SftpFixture;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * P3 — recursive directory operations.
 *
 * Tests wire the Ssh2FunctionsInterface mock so that sftpMkdir / sftpRmdir
 * / sftpUnlink / sftpStat / sftpStreamUri operate on the SftpFixture
 * tmpdir. This lets walk/uploadDirectory/downloadDirectory/removeDirectoryTree
 * exercise real filesystem semantics (recursion, symlinks, ordering) without
 * needing an SSH server.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(\IDCT\Networking\Ssh\Transfer\StreamCopier::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConfigurationException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConnectionException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\InvalidPathException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\RemoteFilesystemException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\TransferException::class)]
#[UsesClass(RemoteEntry::class)]
#[UsesClass(EntryType::class)]
#[UsesClass(UploadResult::class)]
#[UsesClass(DownloadResult::class)]
#[UsesClass(DirectoryFailure::class)]
#[UsesClass(\IDCT\Networking\Ssh\Directory\SymlinkPolicy::class)]
final class DirectoryOperationsTest extends TestCase
{
    private SftpFixture $fixture;
    private object $session;
    private object $sftpHandle;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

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

    // ─── walk() ───────────────────────────────────────────────────────

    public function testWalkYieldsPostOrder(): void
    {
        // Tree:
        //   /tree/a.txt
        //   /tree/sub/b.txt
        //   /tree/sub/nested/c.txt
        $this->fixture->writeRemote('/tree/a.txt', 'A');
        $this->fixture->writeRemote('/tree/sub/b.txt', 'B');
        $this->fixture->writeRemote('/tree/sub/nested/c.txt', 'C');

        $client = $this->newConnectedClientWithFakeFs();

        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array($client->walk('/tree'), false);

        // Build path → position index so we can assert ordering invariants
        // without depending on readdir's enumeration order.
        $position = [];
        foreach ($entries as $i => $e) {
            $position[$e->path] = $i;
        }

        // All five expected entries are present with the right types.
        $byPath = [];
        foreach ($entries as $e) {
            $byPath[$e->path] = $e;
        }
        self::assertCount(5, $entries);
        self::assertSame(EntryType::File, $byPath['/tree/a.txt']->type);
        self::assertSame(EntryType::File, $byPath['/tree/sub/b.txt']->type);
        self::assertSame(EntryType::File, $byPath['/tree/sub/nested/c.txt']->type);
        self::assertSame(EntryType::Directory, $byPath['/tree/sub/nested']->type);
        self::assertSame(EntryType::Directory, $byPath['/tree/sub']->type);

        // Post-order invariant: every directory comes AFTER its children.
        self::assertGreaterThan($position['/tree/sub/nested/c.txt'], $position['/tree/sub/nested']);
        self::assertGreaterThan($position['/tree/sub/b.txt'], $position['/tree/sub']);
        self::assertGreaterThan($position['/tree/sub/nested'], $position['/tree/sub']);

        // Sizes only present on files.
        self::assertSame(1, $byPath['/tree/a.txt']->size);
        self::assertNull($byPath['/tree/sub']->size);
    }

    public function testWalkRejectsInvalidPath(): void
    {
        $client = $this->newConnectedClientWithFakeFs();
        $this->expectException(InvalidPathException::class);
        iterator_to_array($client->walk('../etc/passwd'), false);
    }

    public function testWalkClassifiesSymlinkAsSymlink(): void
    {
        $this->fixture->writeRemote('/tree/file.txt', 'data');
        symlink(
            $this->fixture->rootDir . '/tree/file.txt',
            $this->fixture->rootDir . '/tree/link.txt',
        );

        $client = $this->newConnectedClientWithFakeFs();
        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array($client->walk('/tree'), false);

        // Symlink yielded alongside the file, NOT recursed into.
        $byPath = [];
        foreach ($entries as $e) {
            $byPath[$e->path] = $e;
        }
        self::assertArrayHasKey('/tree/link.txt', $byPath);
        self::assertSame(EntryType::Symlink, $byPath['/tree/link.txt']->type);
        self::assertNull($byPath['/tree/link.txt']->size);
    }

    public function testWalkFollowResolvesSymlinkToFileAsFile(): void
    {
        $this->fixture->writeRemote('/tree/target.txt', 'payload');
        symlink(
            $this->fixture->rootDir . '/tree/target.txt',
            $this->fixture->rootDir . '/tree/link.txt',
        );

        $client = $this->newConnectedClientWithFakeFs();
        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array(
            $client->walk('/tree', \IDCT\Networking\Ssh\Directory\SymlinkPolicy::Follow),
            false,
        );

        $byPath = [];
        foreach ($entries as $e) {
            $byPath[$e->path] = $e;
        }
        // Under Follow, the link reports as a File with the target's size.
        self::assertSame(EntryType::File, $byPath['/tree/link.txt']->type);
        self::assertSame(7, $byPath['/tree/link.txt']->size, 'size should match the target file');
        // Target itself also yielded — Follow doesn't deduplicate.
        self::assertSame(EntryType::File, $byPath['/tree/target.txt']->type);
    }

    public function testWalkFollowDescendsIntoSymlinkedDirectory(): void
    {
        // Real subtree at /tree/payload; symlink at /tree/alias points to it.
        $this->fixture->writeRemote('/tree/payload/inside.txt', 'x');
        symlink(
            $this->fixture->rootDir . '/tree/payload',
            $this->fixture->rootDir . '/tree/alias',
        );

        $client = $this->newConnectedClientWithFakeFs();
        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array(
            $client->walk('/tree', \IDCT\Networking\Ssh\Directory\SymlinkPolicy::Follow),
            false,
        );

        $paths = array_map(static fn(RemoteEntry $e): string => $e->path, $entries);

        // Walking through the symlink surfaces the target's child under
        // the LINK path — that's the point of Follow.
        self::assertContains('/tree/alias/inside.txt', $paths);
        // And under the canonical path too (both branches were visited).
        self::assertContains('/tree/payload/inside.txt', $paths);
        // The alias entry itself appears as a Directory now (not Symlink).
        $byPath = [];
        foreach ($entries as $e) {
            $byPath[$e->path] = $e;
        }
        self::assertSame(EntryType::Directory, $byPath['/tree/alias']->type);
    }

    public function testWalkFollowDetectsCycleAndDropsRepeatedTarget(): void
    {
        // Self-cycle: /tree/loop is a symlink pointing at /tree itself.
        // Without cycle detection this would re-enter /tree forever.
        $this->fixture->writeRemote('/tree/leaf.txt', 'leaf');
        symlink(
            $this->fixture->rootDir . '/tree',
            $this->fixture->rootDir . '/tree/loop',
        );

        $client = $this->newConnectedClientWithFakeFs();
        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array(
            $client->walk('/tree', \IDCT\Networking\Ssh\Directory\SymlinkPolicy::Follow),
            false,
        );

        $paths = array_map(static fn(RemoteEntry $e): string => $e->path, $entries);
        // Real leaf is reachable EXACTLY once. The exact-count assertion
        // catches a regressed "loops a few times then bails" detector —
        // a NotContains check on the loop entries would still pass for
        // those bugs.
        self::assertSame(
            ['/tree/leaf.txt'],
            array_values(array_filter($paths, static fn(string $p): bool => str_ends_with($p, 'leaf.txt'))),
        );
        // The loop link is not yielded as a Directory entry (the cycle
        // detector skipped it before we descended).
        self::assertNotContains('/tree/loop', $paths);
        // And we definitely didn't recurse into the cycle.
        self::assertNotContains('/tree/loop/leaf.txt', $paths);
    }

    public function testWalkFollowDetectsIndirectCycleThroughChildLink(): void
    {
        // Indirect cycle: /tree contains a regular subdir A; A contains a
        // symlink "back" pointing at /tree. The walk is inside /tree when
        // it meets "back", so it is a cycle although /tree is not the
        // directory that holds the link.
        $this->fixture->writeRemote('/tree/A/inside.txt', 'a');
        symlink(
            $this->fixture->rootDir . '/tree',
            $this->fixture->rootDir . '/tree/A/back',
        );

        $client = $this->newConnectedClientWithFakeFs();
        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array(
            $client->walk('/tree', \IDCT\Networking\Ssh\Directory\SymlinkPolicy::Follow),
            false,
        );

        $paths = array_map(static fn(RemoteEntry $e): string => $e->path, $entries);
        // The real file under A is reached exactly once.
        self::assertSame(
            ['/tree/A/inside.txt'],
            array_values(array_filter($paths, static fn(string $p): bool => str_ends_with($p, 'inside.txt'))),
        );
        // The cycle link "back" is not descended into.
        self::assertEmpty(
            array_filter($paths, static fn(string $p): bool => str_contains($p, '/back/')),
            'no entry should be reached THROUGH /tree/A/back — that\'s the cycle',
        );
    }

    public function testWalkFollowLeavesOutALinkToItsOwnDirectory(): void
    {
        $this->fixture->writeRemote('/tree/A/B/leaf.txt', 'leaf');
        $this->link('/tree/A/B', '/tree/A/B/loop');
        $logger = new CapturingLogger();
        $client = $this->newConnectedClientWithFakeFs();
        $client->setLogger($logger);

        self::assertSame([
            '/tree/A/B/leaf.txt' => EntryType::File,
            '/tree/A/B' => EntryType::Directory,
            '/tree/A' => EntryType::Directory,
        ], $this->followed($client, '/tree'));
        self::assertSame(['/tree/A/B/loop'], $this->remotesLoggedAt($logger, 'debug'));
        self::assertSame(['SFTP walk skipped symlink cycle'], array_column($logger->at('debug'), 'message'));
    }

    public function testWalkFollowEntersALinkAboveTheWalkOnce(): void
    {
        $this->fixture->writeRemote('/tree/A/in.txt', 'a');
        $this->fixture->writeRemote('/tree/top.txt', 't');
        $this->link('/tree', '/tree/A/back');

        // back/A is a real directory the walk is already inside: it is
        // listed, and only the link in it is left out.
        self::assertSame([
            '/tree/A/back/A/in.txt' => EntryType::File,
            '/tree/A/back/A' => EntryType::Directory,
            '/tree/A/back/top.txt' => EntryType::File,
            '/tree/A/back' => EntryType::Directory,
            '/tree/A/in.txt' => EntryType::File,
        ], $this->followed($this->newConnectedClientWithFakeFs(), '/tree/A'));
    }

    public function testWalkFollowEndsAtDirectoriesThatLinkToEachOther(): void
    {
        $this->fixture->writeRemote('/tree/a/a.txt', 'a');
        $this->fixture->writeRemote('/tree/b/b.txt', 'b');
        $this->link('/tree/b', '/tree/a/tob');
        $this->link('/tree/a', '/tree/b/toa');

        self::assertSame([
            '/tree/a/a.txt' => EntryType::File,
            '/tree/a/tob/b.txt' => EntryType::File,
            '/tree/a/tob' => EntryType::Directory,
            '/tree/a' => EntryType::Directory,
            '/tree/b/b.txt' => EntryType::File,
            '/tree/b/toa/a.txt' => EntryType::File,
            '/tree/b/toa' => EntryType::Directory,
            '/tree/b' => EntryType::Directory,
        ], $this->followed($this->newConnectedClientWithFakeFs(), '/tree'));
    }

    public function testWalkFollowEntersEveryLinkToTheSameDirectory(): void
    {
        $this->fixture->writeRemote('/shared/x.txt', 'x');
        mkdir($this->fixture->rootDir . '/tree');
        $this->link('/shared', '/tree/current');
        $this->link('/shared', '/tree/previous');

        self::assertSame([
            '/tree/current/x.txt' => EntryType::File,
            '/tree/current' => EntryType::Directory,
            '/tree/previous/x.txt' => EntryType::File,
            '/tree/previous' => EntryType::Directory,
        ], $this->followed($this->newConnectedClientWithFakeFs(), '/tree'));
    }

    public function testWalkFollowResolvesARemoteDirThatIsALinkItself(): void
    {
        $this->fixture->writeRemote('/tree/file.txt', 'x');
        $this->link('/tree', '/tree/self');
        $this->link('/tree', '/link');

        self::assertSame(
            ['/link/file.txt' => EntryType::File],
            $this->followed($this->newConnectedClientWithFakeFs(), '/link'),
        );
    }

    public function testWalkFollowEntersADirectoryWhoseNameStartsTheCurrentOne(): void
    {
        $this->fixture->writeRemote('/tree/a/x.txt', 'x');
        mkdir($this->fixture->rootDir . '/tree/ab');
        $this->link('/tree/a', '/tree/ab/toa');

        self::assertSame([
            '/tree/a/x.txt' => EntryType::File,
            '/tree/a' => EntryType::Directory,
            '/tree/ab/toa/x.txt' => EntryType::File,
            '/tree/ab/toa' => EntryType::Directory,
            '/tree/ab' => EntryType::Directory,
        ], $this->followed($this->newConnectedClientWithFakeFs(), '/tree'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function absoluteAndRelativeRemoteDirs(): iterable
    {
        yield 'absolute' => ['/tree'];
        yield 'relative' => ['tree'];
    }

    /**
     * Go's pkg/sftp answers REALPATH with the path it was given, made
     * absolute and cleaned up, links and all.
     */
    #[DataProvider('absoluteAndRelativeRemoteDirs')]
    public function testWalkFollowDoesNotEnterLinksOfAServerThatDoesNotResolveThem(string $remoteDir): void
    {
        $this->fixture->writeRemote('/tree/dir/in.txt', 'x');
        $this->link('/tree/dir', '/tree/ldir');
        $this->link('/tree', '/tree/self');
        $logger = new CapturingLogger();
        $client = $this->newConnectedClientWithFakeFs(
            sftpRealpath: static fn(mixed $h, string $p): string => $p === '.' ? '/' : '/' . trim($p, '/'),
        );
        $client->setLogger($logger);

        self::assertSame([
            $remoteDir . '/dir/in.txt' => EntryType::File,
            $remoteDir . '/dir' => EntryType::Directory,
            $remoteDir . '/ldir' => EntryType::Symlink,
            $remoteDir . '/self' => EntryType::Symlink,
        ], $this->followed($client, $remoteDir));
        self::assertSame(
            [$remoteDir . '/ldir', $remoteDir . '/self'],
            $this->remotesLoggedAt($logger, 'notice'),
        );
    }

    /**
     * ext-ssh2 1.4.1 gave '' when the first REALPATH of a session was refused.
     *
     * @return iterable<string, array{string|false}>
     */
    public static function refusedRealpathAnswers(): iterable
    {
        yield 'false' => [false];
        yield 'an empty string' => [''];
    }

    #[DataProvider('refusedRealpathAnswers')]
    public function testWalkFollowKeepsALinkTheServerWillNotResolveAsASymlink(string|false $answer): void
    {
        $this->fixture->writeRemote('/tree/dir/in.txt', 'x');
        $this->link('/tree/dir', '/tree/ldir');
        $logger = new CapturingLogger();
        $client = $this->newConnectedClientWithFakeFs(
            sftpRealpath: fn(mixed $h, string $p): string|false => $p === '/tree/ldir'
                ? $answer
                : $this->fixture->sftpRealpath($p),
        );
        $client->setLogger($logger);

        self::assertSame([
            '/tree/dir/in.txt' => EntryType::File,
            '/tree/dir' => EntryType::Directory,
            '/tree/ldir' => EntryType::Symlink,
        ], $this->followed($client, '/tree'));
        self::assertSame(['/tree/ldir'], $this->remotesLoggedAt($logger, 'notice'));
    }

    public function testWalkFollowAsksRealpathForTheRemoteDirAndForLinksToDirectoriesOnly(): void
    {
        $asked = [];
        $client = $this->clientRecordingRealpath($asked);

        iterator_to_array($client->walk('/tree', SymlinkPolicy::Follow), false);

        self::assertSame(['/tree', '/tree/ldir'], $asked);
    }

    public function testWalkSkipAsksNoRealpath(): void
    {
        $asked = [];
        $client = $this->clientRecordingRealpath($asked);

        iterator_to_array($client->walk('/tree'), false);

        self::assertSame([], $asked);
    }

    public function testWalkFollowKnowsTheServersRootAsADirectoryItIsInside(): void
    {
        $this->fixture->writeRemote('/other/leaf.txt', 'x');
        $this->link('/other', '/other/loop');
        mkdir($this->fixture->rootDir . '/tree');
        $this->link('/', '/tree/up');

        self::assertSame([
            '/tree/up/other/leaf.txt' => EntryType::File,
            '/tree/up/other' => EntryType::Directory,
            '/tree/up/tree' => EntryType::Directory,
            '/tree/up' => EntryType::Directory,
        ], $this->followed($this->newConnectedClientWithFakeFs(), '/tree'));
    }

    public function testWalkListsTheServersRoot(): void
    {
        $this->fixture->writeRemote('/a/x.txt', 'x');
        $client = $this->newConnectedClientWithFakeFs();

        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array($client->walk('/'), false);

        self::assertSame(
            ['/a/x.txt', '/a'],
            array_map(static fn(RemoteEntry $e): string => $e->path, $entries),
        );
    }

    public function testWalkFollowListsTheServersRootAndLeavesOutLinksBackToIt(): void
    {
        $this->fixture->writeRemote('/a/x.txt', 'x');
        $this->link('/a', '/a/self');
        $this->link('/', '/a/top');
        $asked = [];
        $client = $this->newConnectedClientWithFakeFs(
            sftpRealpath: function (mixed $h, string $p) use (&$asked): string|false {
                $asked[] = $p;

                return $this->fixture->sftpRealpath($p);
            },
        );

        self::assertSame(
            ['/a/x.txt' => EntryType::File, '/a' => EntryType::Directory],
            $this->followed($client, '/'),
        );
        // OpenSSH answers an empty path with the login directory.
        self::assertSame('/', $asked[0]);
    }

    public function testWalkFollowDropsTheSlashOfARemoteDirTheServerWillNotResolve(): void
    {
        $this->fixture->writeRemote('/tree/file.txt', 'x');
        $this->link('/tree', '/tree/self');
        $client = $this->newConnectedClientWithFakeFs(
            sftpRealpath: fn(mixed $h, string $p): string|false => $p === '/tree/'
                ? false
                : $this->fixture->sftpRealpath($p),
        );

        self::assertSame(['/tree/file.txt' => EntryType::File], $this->followed($client, '/tree/'));
    }

    public function testWalkFollowThrowsForALinkedDirectoryItCannotList(): void
    {
        $this->fixture->writeRemote('/elsewhere/secret.txt', 'x');
        mkdir($this->fixture->rootDir . '/tree');
        $this->link('/elsewhere', '/tree/ldir');
        $client = $this->newConnectedClientWithFakeFs();
        FakeSftpStreamWrapper::$openFailures['ssh2.sftp://1/tree/ldir'] = true;

        $this->expectException(RemoteFilesystemException::class);
        $this->expectExceptionMessage('Unable to open remote directory: /tree/ldir');
        $this->followed($client, '/tree');
    }

    public function testWalkFollowPreservesSymlinkWhenTargetUnstatable(): void
    {
        // Dangling symlink — link exists, target doesn't. sftpStat on
        // the link's path returns false; Follow should fall back to
        // yielding the link as Symlink rather than crashing or
        // dropping it silently.
        $this->fixture->writeRemote('/tree/anchor.txt', 'a');
        symlink(
            $this->fixture->rootDir . '/tree/nonexistent-target',
            $this->fixture->rootDir . '/tree/dangling',
        );

        $client = $this->newConnectedClientWithFakeFs();
        $this->ssh2->method('sftpRealpath')->willReturn('/'); // the session is alive
        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array(
            $client->walk('/tree', \IDCT\Networking\Ssh\Directory\SymlinkPolicy::Follow),
            false,
        );

        $byPath = [];
        foreach ($entries as $e) {
            $byPath[$e->path] = $e;
        }
        self::assertArrayHasKey('/tree/dangling', $byPath);
        self::assertSame(EntryType::Symlink, $byPath['/tree/dangling']->type);
    }

    public function testWalkFollowYieldsSymlinkForUnusualTargetTypes(): void
    {
        // Symlink to a FIFO/socket/device: targetType resolves to
        // EntryType::Other, but the wrapper preserves the Symlink
        // classification rather than collapsing to Other (the caller
        // gets to see "there's a link here" without us pretending we
        // know what's behind it).
        $this->fixture->writeRemote('/tree/anchor.txt', 'a');
        symlink(
            $this->fixture->rootDir . '/tree/unusual',
            $this->fixture->rootDir . '/tree/special',
        );

        $client = $this->newConnectedClientWithFakeFs(
            sftpStat: function (mixed $h, string $p): array|false {
                $real = $this->fixture->rootDir . '/' . ltrim($p, '/');
                // For the special link, fake a FIFO mode (S_IFIFO=0o010000)
                // so the match in walkInternal falls into the `default`
                // (EntryType::Other) arm.
                if ($p === '/tree/special') {
                    return [
                        'mode' => 0o010000 | 0o644,
                        'dev' => 1,
                        'ino' => 999_999,
                        'size' => 0,
                    ];
                }
                $st = @stat($real);

                return $st === false ? false : $st;
            },
        );

        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array(
            $client->walk('/tree', \IDCT\Networking\Ssh\Directory\SymlinkPolicy::Follow),
            false,
        );

        $byPath = [];
        foreach ($entries as $e) {
            $byPath[$e->path] = $e;
        }
        self::assertArrayHasKey('/tree/special', $byPath);
        self::assertSame(EntryType::Symlink, $byPath['/tree/special']->type);
    }

    public function testWalkFollowGoesOnPastEveryLinkItDoesNotEnter(): void
    {
        $this->fixture->writeRemote('/outside/file', 'x');
        $this->fixture->writeRemote('/outside/dir/in.txt', 'x');
        posix_mkfifo($this->fixture->rootDir . '/outside/pipe', 0o644);
        // A plain file is the last name: a walk that stops early misses it.
        $this->fixture->writeRemote('/tree/z.txt', 'x');
        $this->link('/outside/gone', '/tree/a-dangling');
        $this->link('/outside/pipe', '/tree/b-pipe');
        $this->link('/outside/file', '/tree/c-file');
        $this->link('/tree', '/tree/d-cycle');
        $this->link('/outside/dir', '/tree/e-dir');

        self::assertSame([
            '/tree/a-dangling' => EntryType::Symlink,
            '/tree/b-pipe' => EntryType::Symlink,
            '/tree/c-file' => EntryType::File,
            '/tree/e-dir/in.txt' => EntryType::File,
            '/tree/e-dir' => EntryType::Directory,
            '/tree/z.txt' => EntryType::File,
        ], $this->followed($this->newConnectedClientWithFakeFs(), '/tree'));
    }

    public function testWalkGivesZeroForAnEmptyFileAndNoSizeWhereTheServerSendsNone(): void
    {
        $this->fixture->writeRemote('/tree/empty', '');
        $this->fixture->writeRemote('/tree/unsized', 'x');
        $this->link('/tree/empty', '/tree/link');
        $client = $this->newConnectedClientWithFakeFs(
            sftpStat: function (mixed $h, string $p): array|false {
                $stat = $this->fixture->sftpStat($p);
                if ($p === '/tree/unsized' && $stat !== false) {
                    unset($stat['size']);
                }

                return $stat;
            },
        );

        $sizes = [];
        foreach ($client->walk('/tree', SymlinkPolicy::Follow) as $entry) {
            $sizes[$entry->path] = $entry->size;
        }

        self::assertSame(['/tree/empty' => 0, '/tree/link' => 0, '/tree/unsized' => null], $sizes);
    }

    public function testAFifoOnTheServerIsListedAsOtherAndSkippedByADownload(): void
    {
        $this->fixture->writeRemote('/source/b.txt', 'bb');
        posix_mkfifo($this->fixture->rootDir . '/source/a-pipe', 0o644);
        $localDest = $this->fixture->rootDir . '/dest';
        $client = $this->newConnectedClientWithFakeFs();

        self::assertSame(
            ['/source/a-pipe' => EntryType::Other, '/source/b.txt' => EntryType::File],
            $this->followed($client, '/source'),
        );
        $result = $client->downloadDirectory('/source', $localDest);

        self::assertSame(['/source/a-pipe'], $result->skipped);
        self::assertSame('bb', file_get_contents($localDest . '/b.txt'));
    }

    public function testWalkFallsBackToSftpStatWhenLstatUnsupported(): void
    {
        // Simulate ancient libssh2 by making the stream-wrapper's url_stat
        // unavailable for a specific entry. We can't override the wrapper's
        // mode flag handling, but we CAN make sftpStat return a known mode
        // when lstat is bypassed. Easiest: mark the URI as a stat failure
        // and verify entryType falls back to sftpStat (which we mock).
        $this->fixture->writeRemote('/tree/orphan.txt', 'data');
        $client = $this->newConnectedClientWithFakeFs();

        // Poison the lstat path so the fallback fires.
        \IDCT\Networking\Ssh\Tests\Support\FakeSftpStreamWrapper::$statFailures['ssh2.sftp://1/tree/orphan.txt'] = true;

        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array($client->walk('/tree'), false);

        // entryType used sftpStat (mocked) which we set to return 0o100000 (file).
        $found = array_filter($entries, static fn(RemoteEntry $e): bool => $e->path === '/tree/orphan.txt');
        self::assertCount(1, $found, 'orphan.txt should be yielded via the sftpStat fallback');
        self::assertSame(EntryType::File, array_values($found)[0]->type);
    }

    public function testWalkClassifiesEntryAsOtherWhenBothStatsFail(): void
    {
        $this->fixture->writeRemote('/tree/ghost.txt', 'data');
        $client = $this->newConnectedClientWithFakeFs(
            sftpStat: fn(): false => false, // both lstat and sftpStat fail
        );
        $this->ssh2->method('sftpRealpath')->willReturn('/'); // the session is alive

        \IDCT\Networking\Ssh\Tests\Support\FakeSftpStreamWrapper::$statFailures['ssh2.sftp://1/tree/ghost.txt'] = true;

        /** @var list<RemoteEntry> $entries */
        $entries = iterator_to_array($client->walk('/tree'), false);
        $found = array_filter($entries, static fn(RemoteEntry $e): bool => $e->path === '/tree/ghost.txt');
        self::assertCount(1, $found);
        self::assertSame(EntryType::Other, array_values($found)[0]->type);
    }

    // ─── uploadDirectory ──────────────────────────────────────────────

    public function testUploadDirectoryRoundTripsNestedTree(): void
    {
        // Local tree (≥ 3 levels, mixed empty / non-empty dirs):
        //   src/a.txt
        //   src/sub/b.txt
        //   src/sub/deep/c.txt
        //   src/sub/empty/        (empty)
        $root = $this->fixture->rootDir . '/src';
        mkdir($root . '/sub/deep', 0o755, true);
        mkdir($root . '/sub/empty', 0o755, true);
        file_put_contents($root . '/a.txt', 'aaa');
        file_put_contents($root . '/sub/b.txt', 'bb');
        file_put_contents($root . '/sub/deep/c.txt', 'cccc');

        $client = $this->newConnectedClientWithFakeFs(atomic: false);

        $result = $client->uploadDirectory($root, '/remote/dest');

        self::assertInstanceOf(UploadResult::class, $result);
        self::assertSame(3, $result->filesTransferred);
        self::assertSame(3 + 2 + 4, $result->bytesTransferred);
        self::assertSame([], $result->skipped);

        self::assertSame('aaa', $this->fixture->readRemote('/remote/dest/a.txt'));
        self::assertSame('bb', $this->fixture->readRemote('/remote/dest/sub/b.txt'));
        self::assertSame('cccc', $this->fixture->readRemote('/remote/dest/sub/deep/c.txt'));
        self::assertTrue(is_dir($this->fixture->rootDir . '/remote/dest/sub/empty'));
    }

    public function testUploadDirectorySkipsSymlinks(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root, 0o755, true);
        file_put_contents($root . '/file.txt', 'real');
        symlink($root . '/file.txt', $root . '/link.txt');

        $client = $this->newConnectedClientWithFakeFs(atomic: false);
        $result = $client->uploadDirectory($root, '/remote/dest');

        self::assertSame(1, $result->filesTransferred); // only the regular file
        self::assertCount(1, $result->skipped);
        self::assertSame($root . '/link.txt', $result->skipped[0]);
    }

    /**
     * @return iterable<string, array{SymlinkPolicy, string}>
     */
    public static function linksAnUploadSkips(): iterable
    {
        yield 'any link under Skip' => [SymlinkPolicy::Skip, ''];
        yield 'a cycle under Follow' => [SymlinkPolicy::Follow, ' (cycle)'];
    }

    #[DataProvider('linksAnUploadSkips')]
    public function testUploadDirectorySendsTheRestAfterASkippedLink(SymlinkPolicy $symlinks, string $suffix): void
    {
        $client = $this->newConnectedClientWithFakeFs();
        $linkListedFirst = [];
        // A local directory is listed in the filesystem's own order. With two
        // names, each the link once, and each entry made first once, one of
        // the four directories lists its link before its file.
        foreach ([['a', 'b'], ['b', 'a']] as [$link, $file]) {
            foreach ([true, false] as $linkMadeFirst) {
                $name = $link . '-' . (int) $linkMadeFirst;
                $root = $this->fixture->rootDir . '/' . $name;
                mkdir($root);
                if ($linkMadeFirst) {
                    symlink($root, $root . '/' . $link);
                    file_put_contents($root . '/' . $file, 'x');
                } else {
                    file_put_contents($root . '/' . $file, 'x');
                    symlink($root, $root . '/' . $link);
                }
                $listed = array_values(array_diff(scandir($root, SCANDIR_SORT_NONE), ['.', '..']));
                $linkListedFirst[] = $listed[0] === $link;

                $result = $client->uploadDirectory($root, '/remote/' . $name, symlinks: $symlinks);

                self::assertSame([$root . '/' . $link . $suffix], $result->skipped);
                self::assertSame('x', $this->fixture->readRemote('/remote/' . $name . '/' . $file));
            }
        }
        self::assertContains(true, $linkListedFirst, 'No directory lists its link first, so nothing is proven.');
    }

    public function testUploadDirectoryCreatesDirectoriesWithMode0755(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root . '/sub', 0o755, true);
        $made = [];
        $client = $this->newConnectedClientWithFakeFs(
            sftpMkdir: function (mixed $h, string $p, int $mode, bool $recursive) use (&$made): bool {
                $made[] = [$p, $mode];

                return mkdir($this->fixture->rootDir . $p, $mode, $recursive);
            },
        );

        // With trailing slashes, which the paths on the server must not keep.
        $client->uploadDirectory($root . '/', '/remote/');

        self::assertSame([['/remote', 0o755], ['/remote/sub', 0o755]], $made);
    }

    public function testUploadDirectoryDoesNotCreateAMissingRootOnTheWayToASubdirectory(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root . '/sub', 0o755, true);
        file_put_contents($root . '/sub/x.txt', '1');
        $client = $this->newConnectedClientWithFakeFs();

        try {
            $client->uploadDirectory($root, '/missing', createRemoteDir: false);
            self::fail('The upload went on without its remote root.');
        } catch (RemoteFilesystemException) {
        }

        self::assertFalse($this->fixture->remoteExists('/missing'));
    }

    public function testUploadDirectoryRejectsMissingLocalDir(): void
    {
        $client = $this->newConnectedClientWithFakeFs();
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('local directory does not exist');
        $client->uploadDirectory('/no/such/path', '/remote/dest');
    }

    public function testUploadDirectoryOnEmptySourceProducesZeroCountsResult(): void
    {
        // Empty source dir: no files, no failures, no skips. Exercises
        // the `max(0, $files)` / `max(0, $bytes)` clamps on the
        // UploadResult constructor where both arguments are 0.
        $root = $this->fixture->rootDir . '/empty-src';
        mkdir($root);

        $client = $this->newConnectedClientWithFakeFs();
        $result = $client->uploadDirectory($root, '/data/dest');

        self::assertSame(0, $result->filesTransferred);
        self::assertSame(0, $result->bytesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame([], $result->failures);
    }

    public function testDownloadDirectoryOnEmptyRemoteProducesZeroCountsResult(): void
    {
        // Empty remote dir: same shape as above but for the
        // DownloadResult clamp pair on the download path.
        mkdir($this->fixture->rootDir . '/data/empty-dest', 0o755, true);
        $localDest = $this->fixture->rootDir . '/dl-empty';

        $client = $this->newConnectedClientWithFakeFs();
        $result = $client->downloadDirectory('/data/empty-dest', $localDest);

        self::assertSame(0, $result->filesTransferred);
        self::assertSame(0, $result->bytesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame([], $result->failures);
    }

    public function testUploadDirectoryRejectsInvalidRemotePath(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root);
        $client = $this->newConnectedClientWithFakeFs();
        $this->expectException(InvalidPathException::class);
        $client->uploadDirectory($root, '../etc');
    }

    public function testUploadDirectoryCreatesRemoteRootWhenMissing(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root);
        file_put_contents($root . '/x.txt', '1');

        $client = $this->newConnectedClientWithFakeFs(atomic: false);
        $client->uploadDirectory($root, '/fresh/remote/root');

        self::assertTrue(is_dir($this->fixture->rootDir . '/fresh/remote/root'));
        self::assertSame('1', $this->fixture->readRemote('/fresh/remote/root/x.txt'));
    }

    public function testUploadDirectoryDoesNotCreateRemoteRootWhenFlagIsFalse(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root);
        file_put_contents($root . '/x.txt', '1');
        // Pre-create the remote root manually so the upload still succeeds —
        // we just want to verify createRemoteDir=false doesn't mkdir it for us.
        mkdir($this->fixture->rootDir . '/preexisting', 0o755);

        $mkdirCalls = 0;
        $client = $this->newConnectedClientWithFakeFs(
            atomic: false,
            onMkdir: function () use (&$mkdirCalls): void {
                $mkdirCalls++;
            },
        );

        $client->uploadDirectory($root, '/preexisting', createRemoteDir: false);

        // Only the per-subdir mkdirs (zero in this case — root has no subdirs)
        // should fire. With the root flag false, the toplevel mkdir is skipped.
        self::assertSame(0, $mkdirCalls);
    }

    public function testUploadDirectoryRaisesWhenSftpMkdirFails(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root . '/sub', 0o755, true);
        file_put_contents($root . '/sub/x.txt', '1');

        $client = $this->newConnectedClientWithFakeFs(
            atomic: false,
            sftpMkdir: fn(): false => false,
        );

        $this->expectException(RemoteFilesystemException::class);
        $this->expectExceptionMessage('unable to create remote directory');
        $client->uploadDirectory($root, '/remote');
    }

    /** @return iterable<string, array{bool, bool}> */
    public static function listenersThatTouchASentFile(): iterable
    {
        yield 'moved away, strict' => [true, false];
        yield 'moved away, best effort' => [true, true];
        yield 'emptied, strict' => [false, false];
        yield 'emptied, best effort' => [false, true];
    }

    #[DataProvider('listenersThatTouchASentFile')]
    public function testUploadDirectoryCountsWhatItSentWhateverTheListenerDoesToTheFile(
        bool $moveAway,
        bool $bestEffort,
    ): void {
        $root = $this->fixture->rootDir . '/src';
        $archive = $this->fixture->rootDir . '/archive';
        mkdir($root);
        mkdir($archive);
        $contents = ['a.txt' => 'aaa', 'b.txt' => 'bb', 'empty.txt' => ''];
        foreach ($contents as $name => $content) {
            file_put_contents($root . '/' . $name, $content);
        }
        $listener = $this->onEvery('completed', function () use ($root, $archive, $contents, $moveAway): void {
            foreach (array_keys($contents) as $name) {
                if (is_file($root . '/' . $name) && $this->fixture->remoteExists('/remote/dest/' . $name)) {
                    $moveAway
                        ? rename($root . '/' . $name, $archive . '/' . $name)
                        : file_put_contents($root . '/' . $name, '');
                }
            }
            clearstatcache();
        });

        $result = $this->newConnectedClientWithFakeFs()
            ->uploadDirectory($root, '/remote/dest', progress: $listener, bestEffort: $bestEffort);

        self::assertSame(3, $result->filesTransferred);
        self::assertSame(5, $result->bytesTransferred);
        self::assertSame([], $result->failures);
        self::assertSame([], $result->skipped);
        foreach ($contents as $name => $content) {
            self::assertSame($content, $this->fixture->readRemote('/remote/dest/' . $name));
        }
    }

    public function testUploadDirectoryCountsTheBytesOfAFileThatGrewBeforeItWasCopied(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root);
        file_put_contents($root . '/app.log', 'ab');
        $listener = $this->onEvery('started', function () use ($root): void {
            file_put_contents($root . '/app.log', 'cdefghij', FILE_APPEND);
            clearstatcache();
        });

        $result = $this->newConnectedClientWithFakeFs()
            ->uploadDirectory($root, '/remote/dest', progress: $listener);

        self::assertSame('abcdefghij', $this->fixture->readRemote('/remote/dest/app.log'));
        self::assertSame(10, $result->bytesTransferred);
    }

    public function testUploadDirectoryRecordsALinkWithoutATargetAsATransferFailure(): void
    {
        $root = $this->fixture->rootDir . '/src';
        mkdir($root);
        symlink($root . '/gone', $root . '/link');

        $result = $this->newConnectedClientWithFakeFs()
            ->uploadDirectory($root, '/remote/dest', symlinks: SymlinkPolicy::Follow, bestEffort: true);

        self::assertSame(0, $result->filesTransferred);
        self::assertCount(1, $result->failures);
        self::assertSame($root . '/link', $result->failures[0]->path);
        self::assertSame(TransferException::class, $result->failures[0]->exceptionClass);
    }

    /** @return iterable<string, array{bool}> */
    public static function failureModes(): iterable
    {
        yield 'strict' => [false];
        yield 'best effort' => [true];
    }

    #[DataProvider('failureModes')]
    public function testUploadDirectoryThrowsForALocalDirItCannotRead(bool $bestEffort): void
    {
        if (posix_getuid() === 0) {
            self::markTestSkipped('Cannot make a directory unreadable to root.');
        }
        $root = $this->fixture->rootDir . '/src';
        mkdir($root);
        $client = $this->newConnectedClientWithFakeFs();
        chmod($root, 0o000);

        try {
            $client->uploadDirectory($root, '/remote/dest', bestEffort: $bestEffort);
            self::fail('An unreadable local directory must not give a result.');
        } catch (ConfigurationException $e) {
            $previous = $e->getPrevious();
            self::assertInstanceOf(\UnexpectedValueException::class, $previous);
            self::assertSame(
                'uploadDirectory(): unable to read local directory ' . $root . ': ' . $previous->getMessage(),
                $e->getMessage(),
            );
            self::assertStringContainsString('Permission denied', $e->getMessage());
        } finally {
            chmod($root, 0o755);
        }
    }

    public function testUploadDirectoryThrowsForASubdirectoryItCannotRead(): void
    {
        if (posix_getuid() === 0) {
            self::markTestSkipped('Cannot make a directory unreadable to root.');
        }
        $root = $this->fixture->rootDir . '/src';
        mkdir($root . '/locked', 0o755, true);
        $client = $this->newConnectedClientWithFakeFs();
        chmod($root . '/locked', 0o000);

        try {
            $this->expectException(ConfigurationException::class);
            $this->expectExceptionMessage('unable to read local directory ' . $root . '/locked: ');
            $client->uploadDirectory($root, '/remote/dest');
        } finally {
            chmod($root . '/locked', 0o755);
        }
    }

    public function testUploadDirectoryRecordsASubdirectoryItCannotReadAndSendsTheRest(): void
    {
        if (posix_getuid() === 0) {
            self::markTestSkipped('Cannot make a directory unreadable to root.');
        }
        $root = $this->fixture->rootDir . '/src';
        mkdir($root . '/locked', 0o755, true);
        file_put_contents($root . '/a.txt', 'aaa');
        file_put_contents($root . '/b.txt', 'bb');
        $client = $this->newConnectedClientWithFakeFs();
        chmod($root . '/locked', 0o000);

        try {
            $result = $client->uploadDirectory($root, '/remote/dest', bestEffort: true);
        } finally {
            chmod($root . '/locked', 0o755);
        }

        self::assertSame(2, $result->filesTransferred);
        self::assertSame('aaa', $this->fixture->readRemote('/remote/dest/a.txt'));
        self::assertSame('bb', $this->fixture->readRemote('/remote/dest/b.txt'));
        self::assertCount(1, $result->failures);
        self::assertSame($root . '/locked', $result->failures[0]->path);
        self::assertSame(ConfigurationException::class, $result->failures[0]->exceptionClass);
        self::assertStringContainsString('Permission denied', $result->failures[0]->reason);
    }

    // ─── downloadDirectory ────────────────────────────────────────────

    public function testDownloadDirectoryRoundTripsNestedTree(): void
    {
        $this->fixture->writeRemote('/source/a.txt', 'aaa');
        $this->fixture->writeRemote('/source/sub/b.txt', 'bb');
        $this->fixture->writeRemote('/source/sub/deep/c.txt', 'cccc');
        mkdir($this->fixture->rootDir . '/source/sub/empty', 0o755);

        $localDest = $this->fixture->rootDir . '/dest';
        $client = $this->newConnectedClientWithFakeFs();

        $result = $client->downloadDirectory('/source', $localDest);

        self::assertInstanceOf(DownloadResult::class, $result);
        self::assertSame(3, $result->filesTransferred);
        self::assertSame(3 + 2 + 4, $result->bytesTransferred);
        self::assertSame([], $result->skipped);
        self::assertSame('aaa', file_get_contents($localDest . '/a.txt'));
        self::assertSame('bb', file_get_contents($localDest . '/sub/b.txt'));
        self::assertSame('cccc', file_get_contents($localDest . '/sub/deep/c.txt'));
        self::assertTrue(is_dir($localDest . '/sub/empty'));
    }

    public function testDownloadDirectorySkipsRemoteSymlinks(): void
    {
        $this->fixture->writeRemote('/source/regular.txt', 'data');
        symlink(
            $this->fixture->rootDir . '/source/regular.txt',
            $this->fixture->rootDir . '/source/link.txt',
        );

        $localDest = $this->fixture->rootDir . '/dest';
        $client = $this->newConnectedClientWithFakeFs();

        $result = $client->downloadDirectory('/source', $localDest);

        self::assertSame(1, $result->filesTransferred);
        self::assertSame(['/source/link.txt'], $result->skipped);
        self::assertFileDoesNotExist($localDest . '/link.txt');
    }

    public function testDownloadDirectoryCreatesLocalDestWhenMissing(): void
    {
        $this->fixture->writeRemote('/source/x.txt', 'x');
        $localDest = $this->fixture->rootDir . '/nested/under/here';

        $client = $this->newConnectedClientWithFakeFs();
        $client->downloadDirectory('/source', $localDest);

        self::assertFileExists($localDest . '/x.txt');
    }

    public function testDownloadDirectoryCreatesLocalDirectoriesWithMode0755(): void
    {
        mkdir($this->fixture->rootDir . '/source/sub', 0o755, true);
        $localDest = $this->fixture->rootDir . '/dest';
        $client = $this->newConnectedClientWithFakeFs();

        // Under the usual umask of 022 a mode of 0777 looks like 0755.
        $umask = umask(0);

        try {
            $client->downloadDirectory('/source', $localDest);
        } finally {
            umask($umask);
        }

        clearstatcache();
        self::assertSame(
            [0o755, 0o755],
            [fileperms($localDest) & 0o777, fileperms($localDest . '/sub') & 0o777],
        );
    }

    public function testDownloadDirectoryDownloadsTheServersRoot(): void
    {
        $this->fixture->writeRemote('/a/x.txt', 'x');
        $this->link('/a', '/l');
        // Outside the fixture: inside it, the destination would be part of
        // the tree being downloaded.
        $localDest = sys_get_temp_dir() . '/sftp-test-' . bin2hex(random_bytes(4));
        $client = $this->newConnectedClientWithFakeFs();

        try {
            $result = $client->downloadDirectory('/', $localDest);

            self::assertSame(1, $result->filesTransferred);
            self::assertSame('x', file_get_contents($localDest . '/a/x.txt'));
            self::assertSame(['/l'], $result->skipped);
        } finally {
            @unlink($localDest . '/a/x.txt');
            @rmdir($localDest . '/a');
            @rmdir($localDest);
        }
    }

    public function testDownloadDirectoryRejectsInvalidRemotePath(): void
    {
        $client = $this->newConnectedClientWithFakeFs();
        $this->expectException(InvalidPathException::class);
        $client->downloadDirectory('../etc/passwd', $this->fixture->rootDir . '/dest');
    }

    public function testDownloadDirectoryFailsWhenLocalDirCannotBeCreated(): void
    {
        if (posix_getuid() === 0) {
            self::markTestSkipped('Cannot make a directory unwritable to root.');
        }
        $unwritable = $this->fixture->rootDir . '/ro';
        mkdir($unwritable, 0o555);

        try {
            $client = $this->newConnectedClientWithFakeFs();
            $this->expectException(ConfigurationException::class);
            $this->expectExceptionMessage('could not be created');
            $client->downloadDirectory('/source', $unwritable . '/child');
        } finally {
            chmod($unwritable, 0o755);
        }
    }

    public function testDownloadDirectoryRaisesWhenLocalMkdirFailsMidWalk(): void
    {
        if (posix_getuid() === 0) {
            self::markTestSkipped('Cannot make a directory unwritable to root.');
        }
        $this->fixture->writeRemote('/source/sub/x.txt', 'x');

        $client = $this->newConnectedClientWithFakeFs();

        // Local dest exists, but is read-only — so the mid-walk mkdir for
        // "sub" should trip the RemoteFilesystemException branch.
        $localDest = $this->fixture->rootDir . '/dest';
        mkdir($localDest, 0o555);

        try {
            $this->expectException(RemoteFilesystemException::class);
            $this->expectExceptionMessage('unable to create local directory');
            $client->downloadDirectory('/source', $localDest);
        } finally {
            chmod($localDest, 0o755);
        }
    }

    // ─── removeDirectoryTree ──────────────────────────────────────────

    public function testRemoveDirectoryTreeRemovesNestedTree(): void
    {
        $this->fixture->writeRemote('/tree/a.txt', 'A');
        $this->fixture->writeRemote('/tree/sub/b.txt', 'B');
        $this->fixture->writeRemote('/tree/sub/nested/c.txt', 'C');
        mkdir($this->fixture->rootDir . '/tree/sub/empty', 0o755);

        $client = $this->newConnectedClientWithFakeFs();
        self::assertSame($client, $client->removeDirectoryTree('/tree'));

        self::assertFalse(is_dir($this->fixture->rootDir . '/tree'));
    }

    public function testRemoveDirectoryTreeUnlinksSymlinks(): void
    {
        $this->fixture->writeRemote('/tree/regular.txt', 'data');
        symlink(
            $this->fixture->rootDir . '/tree/regular.txt',
            $this->fixture->rootDir . '/tree/link.txt',
        );

        $client = $this->newConnectedClientWithFakeFs();
        $client->removeDirectoryTree('/tree');

        self::assertFalse(file_exists($this->fixture->rootDir . '/tree'));
    }

    public function testRemoveDirectoryTreeSeesALinkThatTookADirectorysPlaceAfterAWalk(): void
    {
        $this->fixture->writeRemote('/outside/keep.txt', 'x');
        mkdir($this->fixture->rootDir . '/tree/dir', 0o755, true);
        $client = $this->newConnectedClientWithFakeFs(
            // Not the fixture's sftpStat(): that one empties PHP's stat cache.
            sftpStat: static fn(): array => ['mode' => 0o040755],
        );
        // The first walk loads the classes, which empties the cache too. The
        // second one leaves PHP's answer "directory" for /tree/dir behind.
        iterator_to_array($client->walk('/tree'), false);
        iterator_to_array($client->walk('/tree'), false);

        // Another client's change. PHP's own rmdir() would empty the cache, and
        // so would an assertion before the call under test.
        $swap = proc_open(
            [
                'sh', '-c', 'rmdir "$0" && ln -s "$1" "$0"',
                $this->fixture->rootDir . '/tree/dir', $this->fixture->rootDir . '/outside',
            ],
            [],
            $pipes,
        );
        $swapped = $swap === false ? false : proc_close($swap);
        $client->removeDirectoryTree('/tree');

        self::assertSame(0, $swapped);
        self::assertSame('x', $this->fixture->readRemote('/outside/keep.txt'));
    }

    public function testRemoveDirectoryTreeRaisesWhenUnlinkRefused(): void
    {
        $this->fixture->writeRemote('/tree/x.txt', 'x');

        $client = $this->newConnectedClientWithFakeFs(
            sftpUnlink: fn(): false => false,
        );

        $this->expectException(RemoteFilesystemException::class);
        $this->expectExceptionMessage('unable to remove remote entry');
        $client->removeDirectoryTree('/tree');
    }

    public function testRemoveDirectoryTreeRaisesWhenChildRmdirRefused(): void
    {
        // Nested empty directory; the inner rmdir is rejected.
        mkdir($this->fixture->rootDir . '/tree/inner', 0o755, true);

        $client = $this->newConnectedClientWithFakeFs(
            sftpRmdir: fn(): false => false,
        );

        $this->expectException(RemoteFilesystemException::class);
        $this->expectExceptionMessage('unable to remove remote directory');
        $client->removeDirectoryTree('/tree');
    }

    public function testRemoveDirectoryTreeRaisesWhenRootRmdirRefused(): void
    {
        // Empty dir — child recursion does nothing, the final rmdir on the
        // root must surface the failure.
        mkdir($this->fixture->rootDir . '/tree', 0o755);

        $client = $this->newConnectedClientWithFakeFs(
            sftpRmdir: fn(): false => false,
        );

        $this->expectException(RemoteFilesystemException::class);
        $this->expectExceptionMessage('unable to remove remote directory /tree');
        $client->removeDirectoryTree('/tree');
    }

    public function testRemoveDirectoryTreeRefusesTheServersRoot(): void
    {
        $this->fixture->writeRemote('/a/x.txt', 'x');
        $client = $this->newConnectedClientWithFakeFs();

        try {
            $client->removeDirectoryTree('/');
            self::fail('removeDirectoryTree() accepted the server\'s root');
        } catch (InvalidPathException) {
        }

        self::assertTrue($this->fixture->remoteExists('/a/x.txt'));
    }

    public function testRemoveDirectoryTreeRejectsInvalidPath(): void
    {
        $client = $this->newConnectedClientWithFakeFs();
        $this->expectException(InvalidPathException::class);
        $client->removeDirectoryTree('../etc');
    }

    // ─── before-connect guards: each public directory entry-point must
    // call requireSftp() up front so callers see a typed
    // ConnectionException, not a lazier downstream error. ──────────────

    public function testWalkBeforeConnectThrowsConnectionException(): void
    {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy());
        $this->expectException(\IDCT\Networking\Ssh\Exception\ConnectionException::class);
        // walk() is a generator; the requireSftp() guard must fire BEFORE
        // the generator is constructed so callers don't have to start
        // iterating just to find out the client isn't connected.
        $client->walk('/tree');
    }

    public function testUploadDirectoryBeforeConnectThrowsConnectionException(): void
    {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy());
        $localDir = sys_get_temp_dir() . '/sftp-test-' . bin2hex(random_bytes(4));
        mkdir($localDir);

        try {
            $this->expectException(\IDCT\Networking\Ssh\Exception\ConnectionException::class);
            $client->uploadDirectory($localDir, '/tree');
        } finally {
            @rmdir($localDir);
        }
    }

    public function testDownloadDirectoryBeforeConnectThrowsConnectionException(): void
    {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy());
        $localDir = sys_get_temp_dir() . '/sftp-test-' . bin2hex(random_bytes(4));
        $this->expectException(\IDCT\Networking\Ssh\Exception\ConnectionException::class);

        try {
            $client->downloadDirectory('/tree', $localDir);
        } finally {
            @rmdir($localDir);
        }
    }

    public function testRemoveDirectoryTreeBeforeConnectThrowsConnectionException(): void
    {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy());
        $this->expectException(\IDCT\Networking\Ssh\Exception\ConnectionException::class);
        $client->removeDirectoryTree('/tree');
    }

    // ─── helpers ───────────────────────────────────────────────────────

    /** A listener that runs `$then` at every `started` or `completed` event, whichever `$event` names. */
    private function onEvery(string $event, \Closure $then): ProgressListenerInterface
    {
        return new class ($event, $then) implements ProgressListenerInterface {
            public function __construct(private readonly string $event, private readonly \Closure $then) {}

            public function started(string $operation, ?int $totalBytes): void
            {
                if ($this->event === 'started') {
                    ($this->then)();
                }
            }

            public function progress(int $bytesDone): void {}

            public function completed(int $bytesDone): void
            {
                if ($this->event === 'completed') {
                    ($this->then)();
                }
            }

            public function failed(\Throwable $e): void {}
        };
    }

    /** Links `$link` to `$target`, both paths on the fake server. */
    private function link(string $target, string $link): void
    {
        symlink($this->fixture->rootDir . $target, $this->fixture->rootDir . $link);
    }

    /**
     * walk() under Follow as path => type, in its order. A walk that does
     * not end fails here instead of running on.
     *
     * @return array<string, EntryType>
     */
    private function followed(SftpClient $client, string $remoteDir): array
    {
        $entries = [];
        foreach ($client->walk($remoteDir, SymlinkPolicy::Follow) as $entry) {
            self::assertArrayNotHasKey($entry->path, $entries);
            $entries[$entry->path] = $entry->type;
            self::assertLessThan(200, \count($entries), 'the walk does not end');
        }

        return $entries;
    }

    /**
     * @return list<string> the `remote` of each record at `$level`
     */
    private function remotesLoggedAt(CapturingLogger $logger, string $level): array
    {
        return array_column(array_column($logger->at($level), 'context'), 'remote');
    }

    /**
     * A client on /tree, which holds a directory, a link to it and a link to a file.
     *
     * @param list<string> $asked receives the path of every REALPATH request
     */
    private function clientRecordingRealpath(array &$asked): SftpClient
    {
        $this->fixture->writeRemote('/tree/dir/in.txt', 'x');
        $this->link('/tree/dir', '/tree/ldir');
        $this->link('/tree/dir/in.txt', '/tree/lfile');

        return $this->newConnectedClientWithFakeFs(
            sftpRealpath: function (mixed $h, string $p) use (&$asked): string|false {
                $asked[] = $p;

                return $this->fixture->sftpRealpath($p);
            },
        );
    }

    /**
     * Wires the Ssh2FunctionsInterface mock so sftp* primitives operate on
     * the SftpFixture tmpdir. Optional callables override individual methods
     * for failure-injection tests.
     *
     * @param (callable(mixed, string, int, bool): bool)|null $sftpMkdir
     * @param (callable(mixed, string): bool)|null $sftpRmdir
     * @param (callable(mixed, string): bool)|null $sftpUnlink
     * @param (callable(mixed, string): array<int|string, int>|false)|null $sftpStat
     * @param (callable(mixed, string): void)|null $onMkdir spy hook
     * @param (callable(mixed, string): (string|false))|null $sftpRealpath
     */
    private function newConnectedClientWithFakeFs(
        bool $atomic = false,
        ?callable $sftpMkdir = null,
        ?callable $sftpRmdir = null,
        ?callable $sftpUnlink = null,
        ?callable $sftpStat = null,
        ?callable $onMkdir = null,
        ?callable $sftpRealpath = null,
    ): SftpClient {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy(), $atomic);
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $this->ssh2->method('connect')->willReturn($this->session);
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn($this->sftpHandle);
        $this->ssh2->method('sftpRealpath')->willReturnCallback(
            $sftpRealpath ?? fn(mixed $h, string $p): string|false => $this->fixture->sftpRealpath($p),
        );
        $this->ssh2->method('sftpStreamUri')->willReturnCallback(
            static fn(object $h, string $p): string => 'ssh2.sftp://1/' . ltrim($p, '/'),
        );

        $abs = fn(string $p): string => $this->fixture->rootDir . '/' . ltrim($p, '/');

        $this->ssh2->method('sftpMkdir')->willReturnCallback(
            $sftpMkdir ?? function (mixed $h, string $p, int $mode, bool $recursive) use ($abs, $onMkdir): bool {
                if ($onMkdir !== null) {
                    $onMkdir($h, $p);
                }

                return @mkdir($abs($p), $mode, $recursive) || is_dir($abs($p));
            },
        );
        $this->ssh2->method('sftpRmdir')->willReturnCallback(
            $sftpRmdir ?? static fn(mixed $h, string $p): bool => @rmdir($abs($p)),
        );
        $this->ssh2->method('sftpUnlink')->willReturnCallback(
            $sftpUnlink ?? static fn(mixed $h, string $p): bool => @unlink($abs($p)),
        );
        $this->ssh2->method('sftpStat')->willReturnCallback(
            $sftpStat ?? fn(mixed $h, string $p): array|false => $this->fixture->sftpStat($p),
        );

        $client->connect('example.com');

        return $client;
    }
}

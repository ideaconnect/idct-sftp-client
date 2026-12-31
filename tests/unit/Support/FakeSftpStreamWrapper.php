<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

/**
 * Test-only stream wrapper that maps `ssh2.sftp://N/path` URIs onto a local
 * temp directory so SftpClient's download/upload code paths exercise real
 * stream copy semantics without needing an SSH server.
 *
 * The wrapper is registered/restored per test via {@see SftpFixture}.
 */
final class FakeSftpStreamWrapper
{
    public static string $rootDir = '';

    /** @var array<string, bool> Map of URIs that should fail to open (read or write). */
    public static array $openFailures = [];

    /** @var array<string, bool> Map of paths that should be reported as missing by url_stat. */
    public static array $statFailures = [];

    /** @var array<string, bool> Map of URIs whose stream_read should always return false. */
    public static array $readFailures = [];

    /** @var array<string, bool> Map of URIs whose stream_write should always return false. */
    public static array $writeFailures = [];

    /** @var array<string, bool> Map of URIs whose open stream answers no fstat, as a server that refuses it. */
    public static array $fstatFailures = [];

    /**
     * SFTP handles (the URI's host) whose session is dead: every stat,
     * fstat, opendir, readdir, open, read and write on them fails.
     *
     * @var array<int|string, bool>
     */
    public static array $deadHandles = [];

    /** How many files and directories are open: a session that ends under one crashes the real ext-ssh2. */
    public static int $openStreams = 0;

    /**
     * Whether an open creates the missing parent directories of its path.
     * No server does: a test that must see a directory left uncreated sets
     * this to false.
     */
    public static bool $createsParents = true;

    /**
     * Runs before each `lstat`, `stat`, `opendir`, `readdir`, `open`, `read`
     * and `write`, with that name and the URI. A test ends the session from it
     * (see {@see $deadHandles}) at the call it picks; that call then fails
     * already. It runs before an open stream's `fstat` as well, and as
     * `openAnswer` once an open has reached the file.
     *
     * @var (\Closure(string, string): void)|null
     */
    public static ?\Closure $beforeCall = null;

    /** @var resource|null */
    public $context = null;

    /** @var resource|false */
    private mixed $handle = false;

    /**
     * Names the open directory has yet to report, sorted: the order
     * readdir() gives on disk differs between filesystems.
     *
     * @var list<string>|null
     */
    private ?array $dirNames = null;

    private string $openedUri = '';

    public static function reset(string $rootDir): void
    {
        self::$rootDir = $rootDir;
        self::$openFailures = [];
        self::$statFailures = [];
        self::$readFailures = [];
        self::$writeFailures = [];
        self::$fstatFailures = [];
        self::$deadHandles = [];
        self::$openStreams = 0;
        self::$beforeCall = null;
        self::$createsParents = true;
    }

    /** Whether the session behind the URI's SFTP handle is dead. */
    public static function isDead(string $uri): bool
    {
        return isset(self::$deadHandles[(string) parse_url($uri, PHP_URL_HOST)]);
    }

    private static function fails(string $call, string $uri): bool
    {
        if (self::$beforeCall !== null) {
            (self::$beforeCall)($call, $uri);
        }

        return self::isDead($uri);
    }

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        if (self::fails('open', $path) || isset(self::$openFailures[$path])) {
            return false;
        }

        $this->openedUri = $path;
        $local = $this->toLocal($path);
        if (self::$createsParents) {
            $this->ensureParent($local);
        }
        $this->handle = @fopen($local, $mode);
        if ($this->handle !== false) {
            ++self::$openStreams;
        }
        // The answer comes back over the same session: a drop at
        // `openAnswer` loses it after the file was created.
        if (self::fails('openAnswer', $path)) {
            $this->stream_close();

            return false;
        }

        return $this->handle !== false;
    }

    public function stream_read(int $count): string|false
    {
        if ($this->handle === false) {
            return false;
        }
        if (self::fails('read', $this->openedUri) || isset(self::$readFailures[$this->openedUri])) {
            return false;
        }

        return fread($this->handle, $count);
    }

    public function stream_write(string $data): int
    {
        if ($this->handle === false) {
            return 0;
        }
        if (self::fails('write', $this->openedUri) || isset(self::$writeFailures[$this->openedUri])) {
            // Returning 0 (less than $data length) signals "no progress" to
            // stream_copy_to_stream and aborts the copy with false.
            return 0;
        }
        $written = fwrite($this->handle, $data);

        return $written === false ? 0 : $written;
    }

    public function stream_eof(): bool
    {
        return $this->handle === false || feof($this->handle);
    }

    public function stream_close(): void
    {
        if ($this->handle !== false) {
            fclose($this->handle);
            $this->handle = false;
            --self::$openStreams;
        }
    }

    public function stream_tell(): int
    {
        if ($this->handle === false) {
            return 0;
        }
        $pos = ftell($this->handle);

        return $pos === false ? 0 : $pos;
    }

    public function stream_seek(int $offset, int $whence = SEEK_SET): bool
    {
        if ($this->handle === false) {
            return false;
        }

        return fseek($this->handle, $offset, $whence) === 0;
    }

    /**
     * @return array<int|string, int>|false
     */
    public function stream_stat(): array|false
    {
        if ($this->handle === false) {
            return false;
        }
        if (self::fails('fstat', $this->openedUri) || isset(self::$fstatFailures[$this->openedUri])) {
            return false;
        }

        return fstat($this->handle);
    }

    /**
     * @return array<int|string, int>|false
     */
    public function url_stat(string $path, int $flags): array|false
    {
        $isLstat = ($flags & STREAM_URL_STAT_LINK) === STREAM_URL_STAT_LINK;
        if (self::fails($isLstat ? 'lstat' : 'stat', $path) || isset(self::$statFailures[$path])) {
            return false;
        }

        $local = $this->toLocal($path);
        // is_link() catches dangling symlinks too (file_exists follows
        // links and returns false on broken ones, which would
        // mis-report the link as "missing" for lstat-style calls).
        if (! file_exists($local) && ! is_link($local)) {
            return false;
        }

        return $isLstat ? lstat($local) : stat($local);
    }

    public function dir_opendir(string $path, int $options): bool
    {
        if (self::fails('opendir', $path) || isset(self::$openFailures[$path])) {
            return false;
        }

        $local = $this->toLocal($path);
        if (! is_dir($local)) {
            return false;
        }

        $names = scandir($local);
        if ($names === false) {
            return false;
        }
        $this->openedUri = $path;
        $this->dirNames = $names;
        ++self::$openStreams;

        return true;
    }

    public function dir_readdir(): string|false
    {
        if ($this->dirNames === null || self::fails('readdir', $this->openedUri)) {
            return false;
        }

        return array_shift($this->dirNames) ?? false;
    }

    public function dir_closedir(): bool
    {
        $wasOpen = $this->dirNames !== null;
        $this->dirNames = null;
        if ($wasOpen) {
            --self::$openStreams;
        }

        return $wasOpen;
    }

    private function toLocal(string $uri): string
    {
        // "ssh2.sftp://123/some/path" -> "$rootDir/some/path"
        $parsed = parse_url($uri);
        $rawPath = $parsed['path'] ?? '';

        return rtrim(self::$rootDir, '/') . '/' . ltrim($rawPath, '/');
    }

    private function ensureParent(string $localPath): void
    {
        $dir = \dirname($localPath);
        if (! is_dir($dir)) {
            @mkdir($dir, 0o755, true);
        }
    }
}

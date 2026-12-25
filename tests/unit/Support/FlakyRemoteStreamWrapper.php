<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

/**
 * Test-only stream wrapper for the remote side of a stream transfer whose
 * open, read or write fails once, at a chosen call, and works again
 * afterwards: the shape of an SSH session that dies in the middle of a
 * copy and is revived by the retry loop's reconnect.
 *
 * URIs `flaky-remote://path` map onto files under {@see $rootDir}. Each
 * read hands out at most {@see MAX_READ_BYTES} bytes, so a read failure
 * can land between two chunks of a small file. The counters span every
 * instance: `$failWriteAt = 2` fails the second write of the whole test,
 * whichever attempt makes it.
 *
 * {@see FakeSftpStreamWrapper}'s failures hold for every call on a URI;
 * this wrapper exists for "fails once in the middle".
 */
final class FlakyRemoteStreamWrapper
{
    public const SCHEME = 'flaky-remote';

    public const MAX_READ_BYTES = 4;

    public static string $rootDir = '';

    /** 1-based number of the stream_open call that fails; 0 = none. */
    public static int $failOpenAt = 0;

    /** 1-based number of the stream_read call that fails; 0 = none. */
    public static int $failReadAt = 0;

    /** 1-based number of the stream_write call that fails; 0 = none. */
    public static int $failWriteAt = 0;

    public static int $opens = 0;

    public static int $reads = 0;

    public static int $writes = 0;

    /** @var resource|null */
    public $context = null;

    /** @var resource|false */
    private mixed $handle = false;

    public static function register(string $rootDir): void
    {
        self::$rootDir = $rootDir;
        self::$failOpenAt = 0;
        self::$failReadAt = 0;
        self::$failWriteAt = 0;
        self::$opens = 0;
        self::$reads = 0;
        self::$writes = 0;
        if (\in_array(self::SCHEME, stream_get_wrappers(), true)) {
            stream_wrapper_unregister(self::SCHEME);
        }
        stream_wrapper_register(self::SCHEME, self::class);
    }

    public static function unregister(): void
    {
        if (\in_array(self::SCHEME, stream_get_wrappers(), true)) {
            stream_wrapper_unregister(self::SCHEME);
        }
    }

    public static function uri(string $remotePath): string
    {
        return self::SCHEME . '://' . ltrim($remotePath, '/');
    }

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        if (++self::$opens === self::$failOpenAt) {
            return false;
        }

        $local = self::$rootDir . '/' . substr($path, \strlen(self::SCHEME . '://'));
        $dir = \dirname($local);
        if (! is_dir($dir)) {
            mkdir($dir, 0o755, true);
        }
        $this->handle = fopen($local, $mode);

        return $this->handle !== false;
    }

    public function stream_read(int $count): string|false
    {
        if ($this->handle === false || ++self::$reads === self::$failReadAt) {
            return false;
        }

        return fread($this->handle, min($count, self::MAX_READ_BYTES));
    }

    public function stream_write(string $data): int
    {
        if ($this->handle === false || ++self::$writes === self::$failWriteAt) {
            return 0;
        }

        $written = fwrite($this->handle, $data);

        return $written === false ? 0 : $written;
    }

    public function stream_eof(): bool
    {
        return $this->handle === false || feof($this->handle);
    }

    public function stream_seek(int $offset, int $whence = \SEEK_SET): bool
    {
        return $this->handle !== false && fseek($this->handle, $offset, $whence) === 0;
    }

    public function stream_tell(): int
    {
        return $this->handle === false ? 0 : (int) ftell($this->handle);
    }

    public function stream_close(): void
    {
        if ($this->handle !== false) {
            fclose($this->handle);
            $this->handle = false;
        }
    }
}

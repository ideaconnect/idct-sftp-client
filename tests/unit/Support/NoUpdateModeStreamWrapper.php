<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

/**
 * Test-only local destination that opens in no `+` mode, the way a
 * write-only target does: `r+b`, `w+b` and `a+b` all fail to open.
 *
 * `no-update-mode://name` maps onto `{$rootDir}/name`. It has `url_stat()`,
 * so `is_file()` and `filesize()` answer for it.
 */
final class NoUpdateModeStreamWrapper
{
    public const SCHEME = 'no-update-mode';

    public static string $rootDir = '';

    /** @var resource|null */
    public $context = null;

    /** @var resource|false */
    private mixed $handle = false;

    public static function register(string $rootDir): void
    {
        self::$rootDir = $rootDir;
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

    public static function uri(string $name): string
    {
        return self::SCHEME . '://' . $name;
    }

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        if (str_contains($mode, '+')) {
            return false;
        }
        $this->handle = fopen(self::toLocal($path), $mode);

        return $this->handle !== false;
    }

    public function stream_write(string $data): int
    {
        if ($this->handle === false) {
            return 0;
        }
        $written = fwrite($this->handle, $data);

        return $written === false ? 0 : $written;
    }

    public function stream_close(): void
    {
        if ($this->handle !== false) {
            fclose($this->handle);
            $this->handle = false;
        }
    }

    /** @return array<int|string, int>|false */
    public function url_stat(string $path, int $flags): array|false
    {
        $local = self::toLocal($path);

        return is_file($local) ? stat($local) : false;
    }

    private static function toLocal(string $path): string
    {
        return self::$rootDir . '/' . substr($path, \strlen(self::SCHEME . '://'));
    }
}

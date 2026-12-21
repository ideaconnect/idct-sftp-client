<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

/**
 * Test-only read stream that cannot seek, the way an HTTP body or an
 * S3 object stream cannot: it has no `stream_seek()`. PHP still reports
 * such a stream as `seekable` in `stream_get_meta_data()`, while every
 * `fseek()` on it returns -1, so it is the case a check of that flag
 * gets wrong.
 *
 * `unseekable-source://anything` serves {@see $content} in reads of at
 * most {@see MAX_READ_BYTES} bytes.
 */
final class UnseekableSourceStreamWrapper
{
    public const SCHEME = 'unseekable-source';

    public const MAX_READ_BYTES = 4;

    public static string $content = '';

    /** @var resource|null */
    public $context = null;

    private int $position = 0;

    public static function register(string $content): void
    {
        self::$content = $content;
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

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        $this->position = 0;

        return true;
    }

    public function stream_read(int $count): string
    {
        $chunk = substr(self::$content, $this->position, min($count, self::MAX_READ_BYTES));
        $this->position += \strlen($chunk);

        return $chunk;
    }

    public function stream_eof(): bool
    {
        return $this->position >= \strlen(self::$content);
    }
}

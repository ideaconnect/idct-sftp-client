<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

/**
 * The clock that `SftpClient` reads with `hrtime()`: PHP's own while
 * {@see $now} is null, else a time the test moves by itself, so that a
 * request can take seconds without a wait. `hrtime.php` puts it in place.
 */
final class FakeClock
{
    /** Nanoseconds, as `hrtime(true)` gives them. */
    public static ?int $now = null;

    public static function pass(int $nanoseconds): void
    {
        self::$now += $nanoseconds;
    }
}

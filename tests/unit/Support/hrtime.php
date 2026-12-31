<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh;

use IDCT\Networking\Ssh\Tests\Support\FakeClock;

/**
 * `SftpClient` calls `hrtime()` without a backslash, so PHP finds this one
 * first. A test file that needs {@see FakeClock} requires this file at its
 * top: PHP looks the function up at the first call only and keeps what it
 * found.
 */
function hrtime(bool $asNumber = false): mixed
{
    return $asNumber && FakeClock::$now !== null ? FakeClock::$now : \hrtime($asNumber);
}

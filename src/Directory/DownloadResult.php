<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Directory;

/**
 * Outcome of a recursive download. Returned by
 * {@see \IDCT\Networking\Ssh\SftpClient::downloadDirectory()}.
 *
 * `skipped` lists the remote paths that were intentionally not
 * transferred: symlinks, files kept back by {@see ConflictPolicy::Skip}
 * because the local file exists, and entries that are neither a file nor
 * a directory or that a live server cannot stat ({@see EntryType::Other}).
 * Each path is built on `$remoteDir` as given, so a relative `$remoteDir`
 * gives relative paths.
 *
 * An entry lost to a dropped SSH session is never in `skipped`: it is in
 * `failures` (best-effort mode), or the call throws.
 */
final readonly class DownloadResult
{
    /**
     * @param int<0, max> $filesTransferred
     * @param int<0, max> $bytesTransferred
     * @param list<string> $skipped REMOTE paths the iteration intentionally bypassed.
     * @param list<DirectoryFailure> $failures Per-entry failures, populated only in best-effort mode.
     */
    public function __construct(
        public int $filesTransferred,
        public int $bytesTransferred,
        public array $skipped = [],
        public array $failures = [],
    ) {}
}

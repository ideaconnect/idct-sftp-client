<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Directory;

/**
 * Outcome of a recursive upload. Returned by
 * {@see \IDCT\Networking\Ssh\SftpClient::uploadDirectory()}.
 *
 * `skipped` lists the local paths that were intentionally not transferred:
 * symlinks under `SymlinkPolicy::Skip` (the default), cycles under
 * `SymlinkPolicy::Follow` (a directory the upload was inside already; the
 * path ends with ` (cycle)`) and the files that `ConflictPolicy::Skip` kept.
 * Each path is built on `$localDir` as given, so a relative `$localDir` gives
 * relative paths.
 */
final readonly class UploadResult
{
    /**
     * @param int<0, max> $filesTransferred
     * @param int<0, max> $bytesTransferred the bytes sent for those files, whatever happened to the
     *        local files afterwards
     * @param list<string> $skipped LOCAL paths the iteration intentionally bypassed.
     * @param list<DirectoryFailure> $failures Per-entry failures, populated only in best-effort mode.
     */
    public function __construct(
        public int $filesTransferred,
        public int $bytesTransferred,
        public array $skipped = [],
        public array $failures = [],
    ) {}
}

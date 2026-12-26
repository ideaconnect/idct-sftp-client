<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Directory;

/**
 * How {@see \IDCT\Networking\Ssh\SftpClient::uploadDirectory()},
 * {@see \IDCT\Networking\Ssh\SftpClient::downloadDirectory()} and
 * {@see \IDCT\Networking\Ssh\SftpClient::walk()} treat symbolic links
 * inside the tree.
 *
 * Default {@see self::Skip} matches the original 1.1 behaviour — the
 * safest choice when you don't know what the symlinks point at.
 */
enum SymlinkPolicy
{
    /**
     * Links are not followed, not even one to a directory.
     * `uploadDirectory()` and `downloadDirectory()` record each one in the
     * result's `skipped` list; `walk()` yields it as
     * {@see EntryType::Symlink}.
     */
    case Skip;

    /**
     * What is followed depends on the call:
     * - `uploadDirectory()` uploads a link's target: a file's contents, or
     *   a directory's tree. A directory that two paths lead to is uploaded
     *   under both. One the upload is inside already, told by `(dev, ino)`,
     *   is a cycle: it is left out and recorded in `skipped` with
     *   ` (cycle)` after its path.
     * - `downloadDirectory()` does not follow links. It records them in
     *   `skipped`.
     * - `walk()` yields a link to a file as that file, and enters a link to
     *   a directory unless the walk is inside that directory already. It
     *   has no `skipped` list, so such a cycle shows only in the log. A
     *   server that does not resolve links in `REALPATH` gets the link as
     *   {@see EntryType::Symlink}.
     */
    case Follow;
}

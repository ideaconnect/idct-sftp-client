<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Directory;

/**
 * How {@see \IDCT\Networking\Ssh\SftpClient::uploadDirectory()} and
 * {@see \IDCT\Networking\Ssh\SftpClient::downloadDirectory()} react when
 * a destination file already exists.
 *
 * Directory entries are unaffected: pre-existing directories are always
 * reused (we mkdir if missing, otherwise descend in). Files are the
 * configurable part.
 *
 * `Skip` and `Fail` look for an existing file once, before the transfer of
 * that file starts. An upload has a second guard: when another client creates
 * the file while ours is being sent, the server refuses to rename our upload
 * onto it, and that is the same conflict. The file is kept. There is no such
 * guard with atomic uploads off, on a server whose rename replaces an existing
 * file (OpenSSH's does not), or for a download. When the session drops right
 * after the server did the rename, the retry finds our own file there and
 * takes it for a conflict.
 */
enum ConflictPolicy
{
    /**
     * Existing destination files are replaced. Default — on the upload
     * side each file goes through the atomic upload's rename, which moves
     * an existing regular file aside when the server refuses to rename
     * onto it (a stock OpenSSH server does) and never replaces a
     * directory; on the download side the local `wb` fopen truncates.
     */
    case Overwrite;

    /**
     * Existing destination files are left as-is; the per-file transfer
     * is skipped and the source path is recorded in
     * {@see UploadResult::$skipped} / {@see DownloadResult::$skipped}.
     */
    case Skip;

    /**
     * Existing destination files cause the operation to abort with a
     * {@see \IDCT\Networking\Ssh\Exception\RemoteFilesystemException}
     * (on upload) or {@see \IDCT\Networking\Ssh\Exception\ConfigurationException}
     * (on download — the local file is the caller's problem, not the
     * server's). Suitable for one-shot deployments that must never
     * clobber.
     */
    case Fail;
}

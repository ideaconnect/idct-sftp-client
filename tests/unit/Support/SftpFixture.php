<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

/**
 * Per-test setup/teardown for the FakeSftpStreamWrapper and a scratch temp
 * directory that backs `ssh2.sftp://` URIs in unit tests.
 */
final class SftpFixture
{
    public readonly string $rootDir;

    public function __construct()
    {
        $this->rootDir = sys_get_temp_dir() . '/idct-sftp-test-' . bin2hex(random_bytes(6));
        mkdir($this->rootDir, 0o755, true);

        FakeSftpStreamWrapper::reset($this->rootDir);

        if (in_array('ssh2.sftp', stream_get_wrappers(), true)) {
            stream_wrapper_unregister('ssh2.sftp');
        }
        stream_wrapper_register('ssh2.sftp', FakeSftpStreamWrapper::class);
    }

    public function __destruct()
    {
        // A fixture held in a reference cycle is destroyed whenever PHP
        // collects it, possibly in a later test: only the active one may
        // unregister the wrapper.
        if (FakeSftpStreamWrapper::$rootDir === $this->rootDir && in_array('ssh2.sftp', stream_get_wrappers(), true)) {
            stream_wrapper_unregister('ssh2.sftp');
        }
        // ext-ssh2 registers its own wrapper once, when PHP loads it, so it
        // stays unregistered after this. No unit test needs it.

        $this->removeDir($this->rootDir);
    }

    public function writeRemote(string $relativePath, string $contents): void
    {
        $abs = $this->rootDir . '/' . ltrim($relativePath, '/');
        $dir = \dirname($abs);
        if (! is_dir($dir)) {
            mkdir($dir, 0o755, true);
        }
        file_put_contents($abs, $contents);
    }

    public function readRemote(string $relativePath): string|false
    {
        return @file_get_contents($this->rootDir . '/' . ltrim($relativePath, '/'));
    }

    public function remoteExists(string $relativePath): bool
    {
        return file_exists($this->rootDir . '/' . ltrim($relativePath, '/'));
    }

    /**
     * What ssh2_sftp_stat() answers: these six keys and no others, as the
     * SFTP protocol carries no device or inode number.
     *
     * @return array<string, int>|false
     */
    public function sftpStat(string $path): array|false
    {
        clearstatcache();
        $stat = @stat($this->rootDir . '/' . ltrim($path, '/'));

        return $stat === false
            ? false
            : array_intersect_key($stat, array_flip(['size', 'uid', 'gid', 'mode', 'atime', 'mtime']));
    }

    /** What OpenSSH answers to REALPATH: every link resolved, with `/` for the server's root. */
    public function sftpRealpath(string $path): string|false
    {
        clearstatcache(true);
        $root = (string) realpath($this->rootDir);
        $resolved = realpath($root . '/' . ltrim($path, '/'));
        if ($resolved === false) {
            return false;
        }
        $below = substr($resolved, \strlen($root));

        return $below === '' ? '/' : $below;
    }

    private function removeDir(string $dir): void
    {
        if (! is_dir($dir)) {
            return;
        }
        $items = scandir($dir);
        if ($items === false) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            // A link to a directory is unlinked, not emptied.
            is_dir($path) && ! is_link($path) ? $this->removeDir($path) : @unlink($path);
        }
        @rmdir($dir);
    }
}

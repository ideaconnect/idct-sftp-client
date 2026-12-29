<?php

declare(strict_types=1);

/**
 * PHPUnit bootstrap.
 *
 * Beyond loading the autoloader, this file relocates the test process'
 * current working directory into `scratch/` under the repo root. Some
 * tests pass relative local paths to `SftpClient::download()` /
 * `resumeDownload()` to exercise documented "no prefix configured"
 * behaviour, and some surface-level mutations from Infection can
 * cause production code to fall through to a local `fopen()` even
 * when a test expects the operation to short-circuit. Without this
 * chdir, those writes land at the repo root and pollute the
 * working tree (b.txt, no-perms, etc.).
 *
 * `scratch/` is `.gitignore`d so anything that does end up here stays
 * out of `git status`; the directory is also a convenient place for
 * humans to drop ad-hoc test artifacts (see CONTRIBUTING.md).
 */
require __DIR__ . '/../vendor/autoload.php';

// In a mutation run Infection loads the mutant through a `file://` wrapper of
// its own. To that wrapper a path that is_readable() refuses is not there (a
// file or directory with mode 000, a link without a target), and under it
// proc_open() cannot open a file as a process's output. Tests that need one of
// these would fail for every mutant, and each failure counts as a kill. So
// load all of src/ now, the mutant with it, and give the tests PHP's own
// `file://` back.
if (class_exists(\Infection\StreamWrapper\IncludeInterceptor::class, false)) {
    $src = \dirname(__DIR__) . '/src';
    foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($src, \FilesystemIterator::SKIP_DOTS)) as $file) {
        // PSR-4: the class name is the path below src/ without `.php`.
        class_exists('IDCT\\Networking\\Ssh\\' . str_replace('/', '\\', substr($file->getPathname(), \strlen($src) + 1, -4)));
    }
    \Infection\StreamWrapper\IncludeInterceptor::disable();
}

$scratch = \dirname(__DIR__) . '/scratch';
if (! is_dir($scratch) && ! @mkdir($scratch, 0o755, true) && ! is_dir($scratch)) {
    throw new \RuntimeException("Could not create scratch directory at {$scratch}");
}
if (! @chdir($scratch)) {
    throw new \RuntimeException("Could not chdir to scratch directory at {$scratch}");
}

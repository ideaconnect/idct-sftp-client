<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\Support;

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;

/**
 * `tests/bootstrap.php` in an Infection mutation run (#109). The mutant is a
 * changed copy of a file of `src/`, loaded through a `file://` wrapper of
 * Infection's own, which does not see a link without a target. The
 * bootstrap has to load the mutant first and drop the wrapper after.
 *
 * A child process puts the wrapper in place, so that the run of this test
 * keeps its own `file://`.
 */
#[CoversNothing]
final class BootstrapTest extends TestCase
{
    /**
     * Arguments: the repository, the changed copy, the link without a target.
     * The changed file must be one that no other file of `src/` loads.
     */
    private const CHILD = <<<'PHP'
        <?php
        [, $repository, $mutant, $link] = $argv;
        require $repository . '/vendor/autoload.php';
        Infection\StreamWrapper\IncludeInterceptor::intercept($repository . '/src/Retry/NoRetryPolicy.php', $mutant);
        Infection\StreamWrapper\IncludeInterceptor::enable();
        $linkSeenBefore = is_link($link);
        require $repository . '/tests/bootstrap.php';
        clearstatcache();
        echo json_encode([
            'linkSeenBefore' => $linkSeenBefore,
            'mutantLoaded' => defined('IDCT_SFTP_BOOTSTRAP_TEST_MUTANT'),
            'linkSeenAfter' => is_link($link),
        ]);
        PHP;

    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/idct-bootstrap-' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0o700, true);
    }

    protected function tearDown(): void
    {
        foreach (['child.php', 'mutant.php', 'link'] as $name) {
            @unlink($this->tmpDir . '/' . $name);
        }
        @rmdir($this->tmpDir);
    }

    public function testLoadsTheMutantAndThenGivesPhpsOwnFileWrapperBack(): void
    {
        $repository = \dirname(__DIR__, 3);
        $source = file_get_contents($repository . '/src/Retry/NoRetryPolicy.php');
        self::assertIsString($source);
        file_put_contents(
            $this->tmpDir . '/mutant.php',
            $source . "\ndefine('IDCT_SFTP_BOOTSTRAP_TEST_MUTANT', true);\n",
        );
        file_put_contents($this->tmpDir . '/child.php', self::CHILD);
        self::assertTrue(symlink($this->tmpDir . '/no-target', $this->tmpDir . '/link'));

        $process = proc_open(
            [PHP_BINARY, $this->tmpDir . '/child.php', $repository, $this->tmpDir . '/mutant.php', $this->tmpDir . '/link'],
            [1 => ['pipe', 'w'], 2 => ['redirect', 1]],
            $pipes,
        );
        self::assertIsResource($process);
        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        self::assertSame(0, proc_close($process), $output);

        self::assertSame(
            ['linkSeenBefore' => false, 'mutantLoaded' => true, 'linkSeenAfter' => true],
            json_decode($output, true),
            $output,
        );
    }
}

<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Exception\ConnectionException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * The limit `connect()`'s `$timeoutSeconds` puts on the TCP connect (#114).
 *
 * ext-ssh2 connects under PHP's `default_socket_timeout`, so the client sets
 * that option for its `connect()` call and puts the old value back. Each test
 * runs with a value of its own, so that neither PHP's default nor the
 * configured one passes by accident. The host is a listening socket of the
 * test's own, on which no connection is meant to arrive.
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(ExponentialBackoffRetryPolicy::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(ConnectionException::class)]
#[UsesClass(TransferException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Path\PathValidator::class)]
final class ConnectTimeoutTest extends TestCase
{
    private const CONFIGURED = '37';

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    private string $originalTimeout;

    /** @var resource */
    private $server;

    private int $port;

    /** @var list<string|false> `default_socket_timeout` as each `connect()` saw it */
    private array $atConnect = [];

    /** @var list<string|false> `default_socket_timeout` as each login saw it */
    private array $atLogin = [];

    protected function setUp(): void
    {
        $this->originalTimeout = (string) ini_get('default_socket_timeout');
        ini_set('default_socket_timeout', self::CONFIGURED);

        $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        self::assertNotFalse($server, $errstr);
        $this->server = $server;
        $this->port = (int) parse_url((string) stream_socket_get_name($server, false), PHP_URL_PORT);

        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
    }

    protected function tearDown(): void
    {
        fclose($this->server);
        ini_set('default_socket_timeout', $this->originalTimeout);
    }

    public function testAConnectWithATimeoutOpensNoConnectionOfItsOwn(): void
    {
        $this->serverAcceptsTheLogin();

        $this->client()->connect('127.0.0.1', $this->port, 4);

        self::assertFalse(@stream_socket_accept($this->server, 0));
    }

    /** @return iterable<string, array{?int, string}> */
    public static function timeouts(): iterable
    {
        yield 'a timeout' => [4, '4'];
        yield 'a timeout of 0, a limit too' => [0, '0'];
        yield 'a negative timeout, which is none' => [-1, self::CONFIGURED];
        yield 'no timeout' => [null, self::CONFIGURED];
    }

    #[DataProvider('timeouts')]
    public function testTheTimeoutHoldsForTheTcpConnectAndNotForTheLogin(?int $timeout, string $atConnect): void
    {
        $this->serverAcceptsTheLogin();

        $this->client()->connect('127.0.0.1', $this->port, $timeout);

        self::assertSame([$atConnect], $this->atConnect);
        self::assertSame([self::CONFIGURED], $this->atLogin);
        self::assertSame(self::CONFIGURED, ini_get('default_socket_timeout'));
    }

    /** @return iterable<string, array{?int, string}> */
    public static function failureMessages(): iterable
    {
        yield 'with a timeout' => [4, ' (TCP connect timeout: 4 s).'];
        yield 'without one' => [null, '.'];
    }

    #[DataProvider('failureMessages')]
    public function testAFailedConnectNamesTheLimitAndPutsTheOldValueBack(?int $timeout, string $end): void
    {
        $this->ssh2->method('connect')->willReturn(false);

        try {
            $this->client()->connect('127.0.0.1', $this->port, $timeout);
            self::fail('expected a ConnectionException');
        } catch (ConnectionException $e) {
            self::assertSame('Could not connect to 127.0.0.1:' . $this->port . $end, $e->getMessage());
        }

        self::assertSame(self::CONFIGURED, ini_get('default_socket_timeout'));
    }

    public function testAConnectThatThrowsPutsTheOldValueBack(): void
    {
        $this->ssh2->method('connect')->willThrowException(new \LogicException('connect() threw'));

        try {
            $this->client()->connect('127.0.0.1', $this->port, 4);
            self::fail('expected the exception of connect()');
        } catch (\LogicException $e) {
            self::assertSame('connect() threw', $e->getMessage());
        }

        self::assertSame(self::CONFIGURED, ini_get('default_socket_timeout'));
    }

    public function testAReconnectByARetryRunsUnderTheTimeoutAgain(): void
    {
        $this->serverAcceptsTheLogin();
        // The first copy fails and the session no longer answers, so the
        // retry opens another one.
        $this->ssh2->method('sftpStat')->willReturnOnConsecutiveCalls(['size' => 1], false, ['size' => 1]);
        $this->ssh2->method('scpRecv')->willReturnOnConsecutiveCalls(false, true);

        $client = $this->client(new ExponentialBackoffRetryPolicy(1, 1, 1, 0.0));
        $client->connect('127.0.0.1', $this->port, 4);
        $client->scpDownload('/file.bin');

        self::assertSame(['4', '4'], $this->atConnect);
        self::assertSame([self::CONFIGURED, self::CONFIGURED], $this->atLogin);
    }

    public function testWithIniSetDisabledTheConnectRunsAndTheMessageNamesNoLimit(): void
    {
        // A process of its own, with the real adapter: a function cannot be
        // disabled at run time. Nothing listens on port 1.
        $code = <<<'PHP'
            require $argv[1];
            $client = new IDCT\Networking\Ssh\SftpClient(false, null, new IDCT\Networking\Ssh\Retry\NoRetryPolicy());
            $client->setCredentials(IDCT\Networking\Ssh\Auth\Credentials::withPassword('alice', 'secret'));
            try {
                $client->connect('127.0.0.1', 1, 4);
            } catch (IDCT\Networking\Ssh\Exception\ConnectionException $e) {
                echo $e->getMessage();
            }
            PHP;
        $process = proc_open(
            [\PHP_BINARY, '-d', 'disable_functions=ini_set', '-r', $code, '--', __DIR__ . '/../../vendor/autoload.php'],
            [1 => ['pipe', 'w']],
            $pipes,
        );
        self::assertNotFalse($process);
        $output = stream_get_contents($pipes[1]);
        fclose($pipes[1]);

        self::assertSame(0, proc_close($process), (string) $output);
        self::assertSame('Could not connect to 127.0.0.1:1.', $output);
    }

    private function client(?RetryPolicyInterface $policy = null): SftpClient
    {
        $client = new SftpClient(false, $this->ssh2, $policy ?? new NoRetryPolicy());
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));

        return $client;
    }

    /**
     * Doubles for a server that lets every session in, and that note
     * `default_socket_timeout` as each connect and login sees it.
     */
    private function serverAcceptsTheLogin(): void
    {
        $this->ssh2->method('connect')->willReturnCallback(function (): object {
            $this->atConnect[] = ini_get('default_socket_timeout');

            return new \stdClass();
        });
        $this->ssh2->method('authPassword')->willReturnCallback(function (): bool {
            $this->atLogin[] = ini_get('default_socket_timeout');

            return true;
        });
        $this->ssh2->method('sftp')->willReturn(new \stdClass());
    }
}

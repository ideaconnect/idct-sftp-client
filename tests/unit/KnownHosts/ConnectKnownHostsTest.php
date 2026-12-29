<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Tests\KnownHosts;

use IDCT\Networking\Ssh\Auth\AuthMode;
use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Exception\ConnectionException;
use IDCT\Networking\Ssh\Exception\HostKeyVerificationException;
use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;
use IDCT\Networking\Ssh\KnownHosts\HostKeyDecision;
use IDCT\Networking\Ssh\KnownHosts\HostKeyVerifier;
use IDCT\Networking\Ssh\KnownHosts\KnownHostsFile;
use IDCT\Networking\Ssh\KnownHosts\UnknownHostPolicy;
use IDCT\Networking\Ssh\Retry\NoRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Tests\Support\CapturingLogger;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * Covers the P8 plumbing in {@see SftpClient::connect()} that delegates
 * host-key verification to a {@see KnownHostsFile}. The KnownHostsFile
 * parser/appender is covered in detail by KnownHostsFileTest — this class
 * only verifies the decision routing (Trusted / Mismatch / NoEntries +
 * Reject vs TrustOnFirstUse).
 */
#[CoversClass(SftpClient::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\RetryClassifier::class)]
#[UsesClass(\IDCT\Networking\Ssh\Auth\AuthDispatcher::class)]
#[CoversClass(\IDCT\Networking\Ssh\KnownHosts\HostKeyVerifier::class)]
#[CoversClass(\IDCT\Networking\Ssh\KnownHosts\HostKeyVerification::class)]
#[UsesClass(KnownHostsFile::class)]
#[UsesClass(HostKeyDecision::class)]
#[UsesClass(UnknownHostPolicy::class)]
#[UsesClass(AuthMode::class)]
#[UsesClass(Credentials::class)]
#[UsesClass(NoRetryPolicy::class)]
#[UsesClass(FingerprintAlgorithm::class)]
#[UsesClass(FingerprintEncoding::class)]
#[UsesClass(\IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\SshException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConnectionException::class)]
#[UsesClass(HostKeyVerificationException::class)]
#[UsesClass(\IDCT\Networking\Ssh\Exception\ConfigurationException::class)]
final class ConnectKnownHostsTest extends TestCase
{
    private string $tmpDir;
    private object $session;
    private object $sftpHandle;

    /** @var Ssh2FunctionsInterface&MockObject */
    private Ssh2FunctionsInterface $ssh2;

    /** Lowercase-hex SHA-1, 40 chars — the format ssh2_fingerprint hands us. */
    private const SERVER_FP = 'abcdef0123456789abcdef0123456789abcdef01';

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/idct-connect-kh-' . bin2hex(random_bytes(6));
        mkdir($this->tmpDir, 0o700, true);
        $this->session = new \stdClass();
        $this->sftpHandle = new class {
            public function __toString(): string
            {
                return '1';
            }
        };
        $this->ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $this->ssh2->method('connect')->willReturn($this->session);
        $this->ssh2->method('authPassword')->willReturn(true);
        $this->ssh2->method('sftp')->willReturn($this->sftpHandle);
        // HostKeyVerifier::verify() asks for flags 1 (SHA-1 | HEX), the form
        // a sha1-fpr known_hosts entry stores.
        $this->ssh2->method('fingerprint')->with($this->session, 1)->willReturn(self::SERVER_FP);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->tmpDir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->tmpDir);
    }

    public function testTrustedHostConnectsSuccessfully(): void
    {
        $path = $this->tmpDir . '/known';
        file_put_contents($path, 'example.com sha1-fpr ' . self::SERVER_FP . "\n");

        $client = $this->newClient();
        // disconnect() fires on __destruct, so don't pin a "never" expectation
        // here — assert only that connect() completed without throwing.
        $this->ssh2->method('disconnect')->willReturn(true);

        $client->connect('example.com', 22, knownHostsFile: $path);
        self::assertNotNull($client->getCredentials());
    }

    public function testMismatchRejectsRegardlessOfPolicy(): void
    {
        $path = $this->tmpDir . '/mismatch';
        file_put_contents($path, 'example.com sha1-fpr ' . str_repeat('f', 40) . "\n");

        $client = $this->newClient();
        $this->ssh2->expects(self::once())->method('disconnect')->with($this->session)->willReturn(true);

        // Mismatch is a MITM signal — TrustOnFirstUse must NOT override it.
        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('Known-hosts mismatch for example.com:22');
        $client->connect(
            'example.com',
            22,
            knownHostsFile: $path,
            onUnknownHost: UnknownHostPolicy::TrustOnFirstUse,
        );
    }

    public function testUnknownHostUnderRejectPolicyRefusesConnection(): void
    {
        $path = $this->tmpDir . '/known';
        file_put_contents($path, 'other.example.com sha1-fpr ' . str_repeat('1', 40) . "\n");

        $client = $this->newClient();
        $this->ssh2->expects(self::once())->method('disconnect')->with($this->session)->willReturn(true);

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('Unknown host example.com:22');
        $client->connect('example.com', 22, knownHostsFile: $path);
    }

    public function testUnknownHostUnderTofuAppendsAndProceeds(): void
    {
        $path = $this->tmpDir . '/empty';
        file_put_contents($path, '');

        $client = $this->newClient();
        // disconnect() fires on __destruct, so don't pin a "never" expectation
        // here — assert only that connect() completed without throwing.
        $this->ssh2->method('disconnect')->willReturn(true);

        $client->connect(
            'example.com',
            22,
            knownHostsFile: $path,
            onUnknownHost: UnknownHostPolicy::TrustOnFirstUse,
        );

        // The TOFU append wrote our fingerprint to the file.
        $body = file_get_contents($path);
        self::assertStringContainsString('example.com sha1-fpr ' . self::SERVER_FP, $body);

        // A second connect via a fresh client should now classify as Trusted
        // (no TOFU append since the entry already exists). disconnect() still
        // fires on the destructor — that's expected.
        $secondClient = $this->newClient();
        $secondClient->connect('example.com', 22, knownHostsFile: $path);

        // File still has exactly one entry for example.com — no duplicate
        // append on the second connect.
        $reloaded = file_get_contents($path);
        self::assertSame(1, substr_count($reloaded, 'example.com sha1-fpr ' . self::SERVER_FP));
    }

    public function testUnreadableFingerprintAbortsKnownHostsCheck(): void
    {
        $path = $this->tmpDir . '/known';
        file_put_contents($path, 'example.com sha1-fpr ' . self::SERVER_FP . "\n");

        $ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $ssh2->method('connect')->willReturn($this->session);
        $ssh2->method('fingerprint')->with($this->session, 1)->willReturn(false); // unreadable
        $ssh2->expects(self::once())->method('disconnect')->with($this->session)->willReturn(true);

        $client = new SftpClient(false, $ssh2, new NoRetryPolicy());
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('Could not read host key fingerprint for example.com:22');
        $client->connect('example.com', 22, knownHostsFile: $path);
    }

    /**
     * @return iterable<string, array{string|null, string|null, string, string, string}>
     */
    public static function refusedHostKeys(): iterable
    {
        yield 'a wrong pin' => [
            str_repeat('f', 40),
            null,
            'Host key fingerprint mismatch for example.com:22',
            'error',
            'Host key fingerprint mismatch',
        ];
        yield 'a wrong known_hosts entry' => [
            null,
            'example.com sha1-fpr ' . str_repeat('f', 40) . "\n",
            'Known-hosts mismatch for example.com:22',
            'error',
            'Known-hosts: host key mismatch (possible MITM)',
        ];
        yield 'an unknown host under Reject' => [
            null,
            'other.example.com sha1-fpr ' . self::SERVER_FP . "\n",
            'Unknown host example.com:22',
            'notice',
            'Known-hosts: unknown host rejected',
        ];
    }

    /**
     * The policy must not even be asked: a caller's own policy may retry
     * whatever it is asked about.
     */
    #[DataProvider('refusedHostKeys')]
    public function testARefusedHostKeyEndsConnectAtTheFirstHandshake(
        ?string $pin,
        ?string $knownHosts,
        string $message,
        string $logLevel,
        string $logMessage,
    ): void {
        $this->ssh2->expects(self::once())->method('connect');
        $this->ssh2->method('fingerprintFlags')->willReturn(1);
        $policy = $this->createMock(RetryPolicyInterface::class);
        $policy->expects(self::never())->method('nextDelayMs');
        $logger = new CapturingLogger();

        try {
            $this->connectChecking($this->ssh2, $policy, $pin, $knownHosts, $logger);
            self::fail('The host key was accepted.');
        } catch (HostKeyVerificationException $e) {
            self::assertStringContainsString($message, $e->getMessage());
        }

        $last = $logger->records[\count($logger->records) - 1];
        self::assertSame([$logLevel, $logMessage], [$last['level'], $last['message']]);
    }

    /**
     * @return iterable<string, array{string|null, string|null}>
     */
    public static function acceptedHostKeys(): iterable
    {
        yield 'the pin' => [self::SERVER_FP, null];
        yield 'the known_hosts entry' => [null, 'example.com sha1-fpr ' . self::SERVER_FP . "\n"];
    }

    /** A key nobody could read was not refused: the next handshake may show it. */
    #[DataProvider('acceptedHostKeys')]
    public function testAHostKeyThatCannotBeReadIsReadAgainOnANewSession(?string $pin, ?string $knownHosts): void
    {
        $ssh2 = $this->createMock(Ssh2FunctionsInterface::class);
        $ssh2->expects(self::exactly(2))->method('connect')->willReturn($this->session);
        $ssh2->method('fingerprintFlags')->willReturn(1);
        $ssh2->expects(self::exactly(2))->method('fingerprint')
            ->with($this->session, 1)
            ->willReturnOnConsecutiveCalls(false, self::SERVER_FP);
        $ssh2->method('authPassword')->willReturn(true);
        $ssh2->expects(self::once())->method('sftp')->willReturn($this->sftpHandle);
        $policy = $this->createMock(RetryPolicyInterface::class);
        $policy->expects(self::once())->method('nextDelayMs')->with(1)->willReturn(1);

        $this->connectChecking($ssh2, $policy, $pin, $knownHosts);
    }

    public function testKnownHostsAndExpectedFingerprintBothRunSuccessPath(): void
    {
        // Both checks must pass when both are configured. SERVER_FP is a
        // SHA-1, so the pin names FingerprintAlgorithm::Sha1 (flags 1).
        $path = $this->tmpDir . '/known';
        file_put_contents($path, 'example.com sha1-fpr ' . self::SERVER_FP . "\n");

        $client = $this->newClient();
        // disconnect() fires on __destruct, so don't pin a "never" expectation
        // here — assert only that connect() completed without throwing.
        $this->ssh2->method('disconnect')->willReturn(true);
        $this->ssh2->expects(self::once())->method('fingerprintFlags')
            ->with(FingerprintAlgorithm::Sha1, FingerprintEncoding::Hex)
            ->willReturn(1);

        $client->connect(
            'example.com',
            22,
            expectedFingerprint: self::SERVER_FP,
            fingerprintAlgorithm: FingerprintAlgorithm::Sha1,
            fingerprintEncoding: FingerprintEncoding::Hex,
            knownHostsFile: $path,
        );
        self::assertNotNull($client->getCredentials());
    }

    public function testVerifierFlagsOnlyANewEntryAsTofuAppended(): void
    {
        // A direct HostKeyVerifier::verify() call, bypassing SftpClient, so
        // the returned HostKeyVerification is asserted on without a second
        // connect()'s unrelated side effects.
        $path = $this->tmpDir . '/direct';
        file_put_contents($path, '');

        $first = HostKeyVerifier::verify(
            $this->session,
            'example.com',
            22,
            $path,
            UnknownHostPolicy::TrustOnFirstUse,
            $this->ssh2,
        );
        self::assertTrue($first->tofuAppended);
        self::assertSame(self::SERVER_FP, $first->fingerprint);

        // The entry the first call appended makes the host Trusted now, so
        // the second call must not flag it as a fresh TOFU append again.
        $second = HostKeyVerifier::verify(
            $this->session,
            'example.com',
            22,
            $path,
            UnknownHostPolicy::TrustOnFirstUse,
            $this->ssh2,
        );
        self::assertFalse($second->tofuAppended);
        self::assertSame(self::SERVER_FP, $second->fingerprint);
    }

    /** connect() to example.com:22 with a SHA-1 pin, a known_hosts file of that content, or both. */
    private function connectChecking(
        Ssh2FunctionsInterface $ssh2,
        RetryPolicyInterface $policy,
        ?string $pin,
        ?string $knownHosts,
        ?CapturingLogger $logger = null,
    ): void {
        $path = null;
        if ($knownHosts !== null) {
            $path = $this->tmpDir . '/known';
            file_put_contents($path, $knownHosts);
        }
        $client = new SftpClient(false, $ssh2, $policy);
        if ($logger !== null) {
            $client->setLogger($logger);
        }
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));
        $client->connect(
            'example.com',
            22,
            expectedFingerprint: $pin,
            fingerprintAlgorithm: FingerprintAlgorithm::Sha1,
            knownHostsFile: $path,
        );
    }

    private function newClient(): SftpClient
    {
        $client = new SftpClient(false, $this->ssh2, new NoRetryPolicy());
        $client->setCredentials(Credentials::withPassword('alice', 'secret'));

        return $client;
    }
}

<?php
/**
 * 04 — custom RetryPolicyInterface
 *
 * Replaces the default ExponentialBackoffRetryPolicy with one that
 * prints every retry decision, then makes the FIRST connect attempt
 * fail: connect() is retried once and succeeds, and the upload after
 * it runs normally.
 *
 * The failure is simulated by wrapping the Ssh2FunctionsInterface
 * with a decorator whose connect() returns false on the first call
 * only. SftpClient turns that into a ConnectionException ("Could not
 * connect to ..."), which is retryable (only a refused host key, a
 * HostKeyVerificationException, is not), so the client asks the policy
 * for a delay and connects again.
 */

declare(strict_types=1);

require __DIR__ . '/_bootstrap.php';

use IDCT\Networking\Ssh\Auth\Credentials;
use IDCT\Networking\Ssh\Exception\SshException;
use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\SftpClient;
use IDCT\Networking\Ssh\Ssh2\Ssh2Functions;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;

$verbosePolicy = new class implements RetryPolicyInterface {
    public function nextDelayMs(int $attempt, SshException $lastError): int
    {
        $delay = min(2_000, 50 * (2 ** ($attempt - 1)));
        echo "  retry decision: attempt={$attempt} delay={$delay}ms because="
            . $lastError::class . ': ' . $lastError->getMessage() . "\n";

        return $attempt > 3 ? 0 : $delay;
    }
};

$transientConnect = new class (new Ssh2Functions()) implements Ssh2FunctionsInterface {
    private int $connectCallCount = 0;

    public function __construct(private Ssh2FunctionsInterface $inner) {}

    public function connect(string $host, int $port, ?array $methods = null, ?array $callbacks = null): mixed
    {
        $this->connectCallCount++;
        if ($this->connectCallCount === 1) {
            echo "  injecting transient connect failure (call #1)\n";

            return false;
        }
        echo "  passing connect through (call #{$this->connectCallCount})\n";

        return $this->inner->connect($host, $port, $methods, $callbacks);
    }

    public function supportsTimeout(): bool { return $this->inner->supportsTimeout(); }
    public function setTimeout(mixed $session, int $seconds): void { $this->inner->setTimeout($session, $seconds); }
    public function sftpRename(mixed $sftp, string $from, string $to): bool
    { return $this->inner->sftpRename($sftp, $from, $to); }
    public function fingerprintFlags(FingerprintAlgorithm $algorithm, FingerprintEncoding $encoding): ?int
    { return $this->inner->fingerprintFlags($algorithm, $encoding); }
    public function fingerprint(mixed $session, int $flags): string|false
    { return $this->inner->fingerprint($session, $flags); }
    public function authNone(mixed $session, string $username): bool
    { return $this->inner->authNone($session, $username); }
    public function authPassword(mixed $session, string $username, string $password): bool
    { return $this->inner->authPassword($session, $username, $password); }
    public function authPublicKey(mixed $session, string $username, string $publicKey, string $privateKey, ?string $passphrase = null): bool
    { return $this->inner->authPublicKey($session, $username, $publicKey, $privateKey, $passphrase); }
    public function sftp(mixed $session): mixed { return $this->inner->sftp($session); }
    public function sftpStat(mixed $sftp, string $path): array|false { return $this->inner->sftpStat($sftp, $path); }
    public function sftpMkdir(mixed $sftp, string $path, int $mode, bool $recursive): bool
    { return $this->inner->sftpMkdir($sftp, $path, $mode, $recursive); }
    public function sftpRmdir(mixed $sftp, string $path): bool { return $this->inner->sftpRmdir($sftp, $path); }
    public function sftpUnlink(mixed $sftp, string $path): bool { return $this->inner->sftpUnlink($sftp, $path); }
    public function sftpRealpath(mixed $sftp, string $path): string|false { return $this->inner->sftpRealpath($sftp, $path); }
    public function scpRecv(mixed $session, string $remotePath, string $localPath): bool
    { return $this->inner->scpRecv($session, $remotePath, $localPath); }
    public function scpSend(mixed $session, string $localPath, string $remotePath, int $mode): bool
    { return $this->inner->scpSend($session, $localPath, $remotePath, $mode); }
    public function exec(mixed $session, string $command): mixed { return $this->inner->exec($session, $command); }
    public function disconnect(mixed $session): bool { return $this->inner->disconnect($session); }
    public function sftpStreamUri(mixed $sftp, string $path): string { return $this->inner->sftpStreamUri($sftp, $path); }
};

$s = idct_example_settings();
$client = new SftpClient(false, $transientConnect, $verbosePolicy);
$client->setCredentials(Credentials::withPassword($s['user'], $s['pass']));
idct_example_section('connect — expect 1 retry, then success');
$client->connect($s['host'], $s['port']);
echo "connect completed.\n";

$tmp = sys_get_temp_dir() . '/idct-example-04-' . bin2hex(random_bytes(4));
mkdir($tmp);
$local = $tmp . '/transient.bin';
file_put_contents($local, "retried successfully");

idct_example_section('upload');
$client->upload($local, '/data/example-04-transient.bin');
echo "upload completed.\n";

idct_example_section('cleanup');
$client->remove('/data/example-04-transient.bin');
unlink($local);
rmdir($tmp);
$client->close();

echo "\ndone.\n";

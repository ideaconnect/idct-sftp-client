<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh;

use IDCT\Networking\Ssh\Auth\AuthDispatcher;
use IDCT\Networking\Ssh\Auth\AuthFailureRateLimiter;
use IDCT\Networking\Ssh\Auth\CredentialsInterface;
use IDCT\Networking\Ssh\Auth\CredentialsLoaderInterface;
use IDCT\Networking\Ssh\Checksum\RemoteHasherInterface;
use IDCT\Networking\Ssh\Directory\ConflictPolicy;
use IDCT\Networking\Ssh\Directory\DirectoryFailure;
use IDCT\Networking\Ssh\Directory\DownloadResult;
use IDCT\Networking\Ssh\Directory\EntryType;
use IDCT\Networking\Ssh\Directory\RemoteEntry;
use IDCT\Networking\Ssh\Directory\SymlinkPolicy;
use IDCT\Networking\Ssh\Directory\UploadResult;
use IDCT\Networking\Ssh\Exception\AuthenticationException;
use IDCT\Networking\Ssh\Exception\ConfigurationException;
use IDCT\Networking\Ssh\Exception\ConnectionException;
use IDCT\Networking\Ssh\Exception\HostKeyVerificationException;
use IDCT\Networking\Ssh\Exception\RemoteFilesystemException;
use IDCT\Networking\Ssh\Exception\SshException;
use IDCT\Networking\Ssh\Exception\TransferException;
use IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm;
use IDCT\Networking\Ssh\HostKey\FingerprintEncoding;
use IDCT\Networking\Ssh\KnownHosts\HostKeyVerifier;
use IDCT\Networking\Ssh\KnownHosts\UnknownHostPolicy;
use IDCT\Networking\Ssh\Path\PathValidator;
use IDCT\Networking\Ssh\Progress\ProgressListenerInterface;
use IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy;
use IDCT\Networking\Ssh\Retry\RetryClassifier;
use IDCT\Networking\Ssh\Retry\RetryPolicyInterface;
use IDCT\Networking\Ssh\Security\SecurityProfile;
use IDCT\Networking\Ssh\Ssh2\Ssh2Functions;
use IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface;
use IDCT\Networking\Ssh\Transfer\StreamCopier;
use IDCT\Networking\Ssh\Transfer\TcpProbe;
use Psr\Log\LoggerAwareInterface;
use Psr\Log\LoggerAwareTrait;
use Psr\Log\NullLogger;

final class SftpClient implements SftpClientInterface, LoggerAwareInterface
{
    use LoggerAwareTrait;

    /**
     * Static credentials used by {@see connect()} when no per-host
     * loader is installed. Mutually exclusive with {@see $credentialsLoader}.
     */
    private ?CredentialsInterface $credentials = null;

    /**
     * Per-host credentials loader. Takes precedence over {@see $credentials}
     * when set — every connect() re-resolves credentials via the loader so
     * a single client can serve multiple hosts with different secrets.
     */
    private ?CredentialsLoaderInterface $credentialsLoader = null;

    /**
     * Live SSH session resource from {@see Ssh2FunctionsInterface::connect()}.
     * `null` before {@see connect()} and after {@see close()}.
     *
     * @var resource|null
     */
    private mixed $sshSession = null;

    /**
     * Live SFTP subsystem resource from {@see Ssh2FunctionsInterface::sftp()}.
     * `null` before {@see connect()} and after {@see close()}.
     *
     * @var resource|null
     */
    private mixed $sftp = null;

    /**
     * Login directory of the current SFTP session (where the server
     * started it), against which relative remote paths are resolved.
     * Asked for on the first relative stream path of a session (see
     * {@see remoteStreamUri()}) and cleared when {@see doConnect()}
     * opens a new session.
     */
    private ?string $loginDirectory = null;

    /**
     * Prepended verbatim to the relative LOCAL destination of
     * {@see download()}, {@see resumeDownload()}, {@see scpDownload()} and
     * {@see downloadDirectory()} (see {@see prefixedLocal()}). Absolute
     * paths (those starting with `/`) bypass the prefix, and an upload's
     * local source never takes it. `''` disables prefixing.
     */
    private string $localPrefix = '';

    /**
     * Prepended via {@see PathValidator::joinRemote()} to the remote path
     * of the methods {@see setRemotePrefix()} lists. `''` disables
     * prefixing. Absolute paths bypass the prefix.
     */
    private string $remotePrefix = '';

    /**
     * When true, every upload/download/resume verifies the post-transfer
     * byte count via a stat round-trip and throws on mismatch. Defaults
     * to the constructor's `$enableFileSizeVerification` flag (false).
     */
    private bool $fileSizeVerificationEnabled;

    /**
     * When true (default), {@see upload()} writes to a hidden `.partial-{uuid}`
     * sibling first, then renames to the final path — see {@see partialPath()}
     * and {@see doUpload()}. A server that refuses to rename onto an existing
     * file gets the replace sequence of {@see renameIntoPlace()}. Servers
     * where rename does not work at all can flip this off via
     * {@see disableAtomicUploads()}; SCP transfers are never atomic (no
     * temp+rename possible) regardless of this flag.
     */
    private bool $atomicUploads;

    /**
     * Bytes per fread/fwrite call inside {@see StreamCopier::copy()}. 1 MiB
     * is a safe default — some networks are dramatically faster with 8 MiB
     * but the floor below which transfers visibly stutter is around 64 KiB.
     * Adjust via {@see setChunkSize()}.
     *
     * Constrained to int<1, max> via the constructor + setter — fread()
     * requires a positive length, and the validation throws on smaller.
     *
     * @var int<1, max>
     */
    private int $chunkSize;

    /** Default chunk size if the caller doesn't override (1 MiB). */
    public const DEFAULT_CHUNK_SIZE = 1 << 20;

    /**
     * Highest limit of {@see setRequestTimeout()} in seconds. libssh2 hands
     * the milliseconds to `poll()` as an `int`, and it is given a second
     * more than the limit, see {@see Ssh2Functions::setTimeout()}.
     */
    private const MAX_REQUEST_TIMEOUT = 2147482;

    private readonly Ssh2FunctionsInterface $ssh2;

    /**
     * Per-connection identifier used in every log record so downstream
     * aggregation can group operations by session. Reset on each connect(),
     * cleared on close().
     */
    private ?string $correlationId = null;

    /** Host of the currently-established session; null when disconnected. */
    private ?string $host = null;

    /** Port of the currently-established session; null when disconnected. */
    private ?int $port = null;

    // ── stored connect arguments, used by lazy reconnect on retry ─────────
    /** TCP probe timeout from the last connect(); `null` means no pre-probe. */
    private ?int $timeoutSeconds = null;

    /** Limit for each request of the next session in seconds, see {@see setRequestTimeout()}; `null` means none. */
    private ?int $requestTimeout = null;

    /** The limit the current session was opened with; `null` means none. */
    private ?int $sessionTimeout = null;

    /**
     * SFTP handles on which a request got no answer within the limit. The
     * answer can still come, and libssh2 then gives it to the next request
     * of the same kind, so {@see ask()} sends nothing over them any more.
     * There can be several: an older call can still run on one when a newer
     * session goes silent too.
     *
     * @var array<int, resource>
     */
    private array $silentSftps = [];

    /**
     * Expected host-key digest to match against on connect, normalised by
     * {@see normaliseExpectedFingerprint()} (lowercase hex for `Hex`, the
     * bytes as given for `Raw`); `null` skips the check.
     */
    private ?string $expectedFingerprint = null;

    /** `ssh2_fingerprint()` flags for `$expectedFingerprint`, from {@see Ssh2FunctionsInterface::fingerprintFlags()}. */
    private int $fingerprintFlags = 0;

    /** Encoding (hex / raw) `$expectedFingerprint` is given in. */
    private FingerprintEncoding $fingerprintEncoding = FingerprintEncoding::Hex;

    /** Path to OpenSSH-format known_hosts file (with optional TOFU entries); `null` disables file-based verification. */
    private ?string $knownHostsFile = null;

    /** What to do when the host isn't in `$knownHostsFile` — Reject (raise) or TrustOnFirstUse (append + proceed). */
    private UnknownHostPolicy $onUnknownHost = UnknownHostPolicy::Reject;

    /** Cipher / MAC / KEX preset; `null` and Compatible both leave libssh2 defaults untouched. */
    private ?SecurityProfile $securityProfile = null;

    /** Optional per-process backoff after consecutive auth failures; `null` disables. */
    private ?AuthFailureRateLimiter $authRateLimiter = null;

    /** Server-side checksum verifier; `null` disables checksum verification. */
    private ?RemoteHasherInterface $remoteHasher = null;

    /** @var list<string> partials the running upload could not delete: its session was dead */
    private array $partialsLeft = [];

    /** How many calls of {@see running()} are running, one inside the other. */
    private int $callsRunning = 0;

    /**
     * How many times {@see close()} was called. A call that has no session
     * at that moment, because it is about to open one, sees by it that the
     * client was closed.
     */
    private int $closes = 0;

    /**
     * Sessions {@see close()} has dropped and that are still to be ended,
     * each with the log scope it had.
     *
     * @var list<array{resource, array<string, mixed>}>
     */
    private array $closedSessions = [];

    /** Retry policy wrapping connect / upload / download / scp; defaulted in the constructor. */
    private RetryPolicyInterface $retryPolicy;

    /**
     * Caller-supplied static context merged into every log record (e.g.
     * request_id, tenant_id). Set via {@see setLogContext()}.
     *
     * @var array<string, mixed>
     */
    private array $logContext = [];

    /**
     * @param bool $enableFileSizeVerification  Enable post-transfer
     *        byte-count verification (one extra stat per file). Off by
     *        default — flip on for paranoid integrity checks.
     * @param Ssh2FunctionsInterface|null $ssh2 ext-ssh2 adapter; pass a
     *        fake in tests, `null` uses the real {@see Ssh2Functions}.
     * @param RetryPolicyInterface|null $retryPolicy Retry strategy; `null`
     *        uses {@see ExponentialBackoffRetryPolicy} with default knobs.
     * @param bool $atomicUploads Write to a hidden `.partial-{uuid}` sibling
     *        and rename onto the final path. On by default.
     * @param int $chunkSize fread/fwrite buffer size in bytes; defaults
     *        to {@see DEFAULT_CHUNK_SIZE} (1 MiB). Must be >= 1.
     *
     * @throws ConfigurationException when `$chunkSize` is less than 1.
     */
    public function __construct(
        bool $enableFileSizeVerification = false,
        ?Ssh2FunctionsInterface $ssh2 = null,
        ?RetryPolicyInterface $retryPolicy = null,
        bool $atomicUploads = true,
        int $chunkSize = self::DEFAULT_CHUNK_SIZE,
    ) {
        if ($chunkSize < 1) {
            throw new ConfigurationException(\sprintf('chunkSize must be >= 1; got %d.', $chunkSize));
        }
        $this->fileSizeVerificationEnabled = $enableFileSizeVerification;
        $this->ssh2 = $ssh2 ?? new Ssh2Functions();
        $this->retryPolicy = $retryPolicy ?? new ExponentialBackoffRetryPolicy();
        $this->atomicUploads = $atomicUploads;
        $this->chunkSize = $chunkSize;
        $this->logger = new NullLogger();
    }

    /** {@inheritDoc} */
    public function setRetryPolicy(RetryPolicyInterface $policy): self
    {
        $this->retryPolicy = $policy;

        return $this;
    }

    /** {@inheritDoc} */
    public function getRetryPolicy(): RetryPolicyInterface
    {
        return $this->retryPolicy;
    }

    /**
     * {@inheritDoc}
     *
     * @param array<string, mixed> $context
     */
    public function setLogContext(array $context): self
    {
        unset($context['correlation_id'], $context['host'], $context['port']);
        $this->logContext = $context;

        return $this;
    }

    /**
     * {@inheritDoc}
     *
     * @return array<string, mixed>
     */
    public function getLogContext(): array
    {
        return $this->logContext;
    }

    /**
     * Best-effort close on garbage collection so a forgotten client
     * doesn't leak the underlying SSH session.
     */
    public function __destruct()
    {
        $this->close();
    }

    /** {@inheritDoc} */
    public function enableFileSizeVerification(): self
    {
        $this->fileSizeVerificationEnabled = true;

        return $this;
    }

    /** {@inheritDoc} */
    public function disableFileSizeVerification(): self
    {
        $this->fileSizeVerificationEnabled = false;

        return $this;
    }

    /** {@inheritDoc} */
    public function enableAtomicUploads(): self
    {
        $this->atomicUploads = true;

        return $this;
    }

    /** {@inheritDoc} */
    public function disableAtomicUploads(): self
    {
        $this->atomicUploads = false;

        return $this;
    }

    /** {@inheritDoc} */
    public function getAtomicUploads(): bool
    {
        return $this->atomicUploads;
    }

    /** {@inheritDoc} */
    public function setChunkSize(int $bytes): self
    {
        if ($bytes < 1) {
            throw new ConfigurationException(\sprintf('chunkSize must be >= 1; got %d.', $bytes));
        }
        $this->chunkSize = $bytes;

        return $this;
    }

    /** {@inheritDoc} */
    public function getChunkSize(): int
    {
        return $this->chunkSize;
    }

    /**
     * Give up a request that the server does not answer within `$seconds`.
     * `null` (the default) waits without end. A new value holds from the
     * next session on, so set it before {@see connect()}. Needs ext-ssh2
     * 1.5.0 or later.
     *
     * The limit is for each request, not for a whole call: a transfer goes
     * on for as long as each packet of about 30 KB gets through in time. A
     * wait can end up to a second late, and a call can wait several times
     * before it ends.
     *
     * A session on which a request got no answer counts as dropped, because
     * a late answer would be taken for the answer to a later request. A
     * refusal that takes longer than the limit has the same effect as no
     * answer. A retried call opens a new session by itself. The other calls
     * fail until one did, or until {@see connect()}.
     *
     * Two waits have no limit: the SSH handshake inside {@see connect()},
     * and the output of the command that a
     * {@see \IDCT\Networking\Ssh\Checksum\ShellSumRemoteHasher} runs.
     *
     * @throws ConfigurationException when `$seconds` is less than 1 or more
     *         than 2147482 (about 24 days), or the loaded ext-ssh2 has no
     *         `ssh2_set_timeout()`.
     */
    public function setRequestTimeout(?int $seconds): self
    {
        if ($seconds !== null && $seconds < 1) {
            throw new ConfigurationException(\sprintf('The request timeout must be >= 1 second; got %d.', $seconds));
        }
        if ($seconds !== null && $seconds > self::MAX_REQUEST_TIMEOUT) {
            throw new ConfigurationException(\sprintf(
                'The request timeout must be <= %d seconds; got %d.',
                self::MAX_REQUEST_TIMEOUT,
                $seconds,
            ));
        }
        if ($seconds !== null && ! $this->ssh2->supportsTimeout()) {
            throw new ConfigurationException(
                'A request timeout is not available with the loaded ext-ssh2: it needs ssh2_set_timeout(), '
                . 'which ext-ssh2 has from 1.5.0 on.',
            );
        }
        $this->requestTimeout = $seconds;

        return $this;
    }

    /** The limit given to {@see setRequestTimeout()}, or `null` when there is none. */
    public function getRequestTimeout(): ?int
    {
        return $this->requestTimeout;
    }

    /** {@inheritDoc} */
    public function setCredentials(CredentialsInterface $credentials): self
    {
        $this->credentials = $credentials;
        // Eagerly clear any loader so subsequent connect() uses the
        // explicit credentials. Keeping both around would be ambiguous.
        $this->credentialsLoader = null;

        return $this;
    }

    /** {@inheritDoc} */
    public function getCredentials(): ?CredentialsInterface
    {
        return $this->credentials;
    }

    /**
     * Install a {@see CredentialsLoaderInterface} that resolves credentials
     * per-host at connect-time. Mutually exclusive with
     * {@see setCredentials()} — setting one clears the other.
     */
    public function setCredentialsLoader(CredentialsLoaderInterface $loader): self
    {
        $this->credentialsLoader = $loader;
        $this->credentials = null;

        return $this;
    }

    /** {@inheritDoc} */
    public function getCredentialsLoader(): ?CredentialsLoaderInterface
    {
        return $this->credentialsLoader;
    }

    /**
     * Install a per-host {@see AuthFailureRateLimiter} that sleeps the
     * caller after repeated authentication failures, complementing
     * server-side lockout protections (fail2ban / sshguard). Pass `null`
     * to disable. Off by default — opt in when the deployment has caller
     * code that might retry connect() on auth errors.
     */
    public function setAuthFailureRateLimiter(?AuthFailureRateLimiter $limiter): self
    {
        $this->authRateLimiter = $limiter;

        return $this;
    }

    /** {@inheritDoc} */
    public function getAuthFailureRateLimiter(): ?AuthFailureRateLimiter
    {
        return $this->authRateLimiter;
    }

    /**
     * {@inheritDoc}
     *
     * Stock implementations live in `src/Checksum/`:
     *  - {@see \IDCT\Networking\Ssh\Checksum\ShellSumRemoteHasher} (ssh2_exec sha256sum)
     *  - {@see \IDCT\Networking\Ssh\Checksum\RedownloadRemoteHasher} (re-fetch + hash)
     */
    public function setRemoteHasher(?RemoteHasherInterface $hasher): self
    {
        $this->remoteHasher = $hasher;

        return $this;
    }

    /** {@inheritDoc} */
    public function getRemoteHasher(): ?RemoteHasherInterface
    {
        return $this->remoteHasher;
    }

    /** {@inheritDoc} */
    public function setLocalPrefix(string $prefix): self
    {
        $this->localPrefix = $prefix;

        return $this;
    }

    /** {@inheritDoc} */
    public function getLocalPrefix(): string
    {
        return $this->localPrefix;
    }

    /**
     * Resolve a local download destination against {@see $localPrefix}.
     * An absolute path (one that starts with `/`) comes back as given; a
     * relative one gets the prefix prepended verbatim, with no separator
     * added (`/tmp/local-` and `x.bin` give `/tmp/local-x.bin`). Upload
     * sources never go through here: they are used as given.
     */
    private function prefixedLocal(string $path): string
    {
        return str_starts_with($path, '/') ? $path : $this->localPrefix . $path;
    }

    /** {@inheritDoc} */
    public function setRemotePrefix(string $prefix): self
    {
        $this->remotePrefix = $prefix;

        return $this;
    }

    /** {@inheritDoc} */
    public function getRemotePrefix(): string
    {
        return $this->remotePrefix;
    }

    /** {@inheritDoc} */
    public function connect(
        string $host,
        int $port = 22,
        ?int $timeoutSeconds = null,
        ?string $expectedFingerprint = null,
        FingerprintAlgorithm $fingerprintAlgorithm = FingerprintAlgorithm::Sha256,
        FingerprintEncoding $fingerprintEncoding = FingerprintEncoding::Hex,
        ?string $knownHostsFile = null,
        UnknownHostPolicy $onUnknownHost = UnknownHostPolicy::Reject,
        ?SecurityProfile $securityProfile = null,
    ): self {
        // Resolve credentials: a loader (if installed) wins, so credentials
        // get re-resolved per connect() — necessary for callers connecting to
        // different hosts on the same client instance, or for loaders that
        // rotate tokens. Otherwise fall back to whatever setCredentials() set.
        $credentials = $this->credentialsLoader !== null
            ? $this->credentialsLoader->load($host)
            : $this->credentials;
        if ($credentials === null) {
            throw new ConfigurationException(
                'Credentials must be set before calling connect(); use setCredentials() or setCredentialsLoader().',
            );
        }

        // A pin is checked here, before the retry loop and before any session
        // is opened: neither a missing SHA-256 flag nor a malformed pin can be
        // fixed by retrying, and ConfigurationException is never retried.
        $fingerprintFlags = 0;
        if ($expectedFingerprint !== null) {
            $flags = $this->ssh2->fingerprintFlags($fingerprintAlgorithm, $fingerprintEncoding);
            if ($flags === null) {
                throw new ConfigurationException(\sprintf(
                    'FingerprintAlgorithm::%s is not available with the loaded ext-ssh2: SHA-256 host key '
                    . 'fingerprints need ext-ssh2 1.6.1 or later. Upgrade ext-ssh2, or pin the SHA-1 '
                    . 'fingerprint with FingerprintAlgorithm::Sha1.',
                    $fingerprintAlgorithm->name,
                ));
            }
            $fingerprintFlags = $flags;
            $expectedFingerprint = self::normaliseExpectedFingerprint(
                $expectedFingerprint,
                $fingerprintAlgorithm,
                $fingerprintEncoding,
            );
        }

        // Let the old session go first: a connect() that fails must not leave
        // the client on it.
        $this->close();

        // Open the per-connection log scope ONCE; retries reuse the same id
        // so a single aggregator query sees the whole attempt sequence.
        $this->correlationId = bin2hex(random_bytes(8));
        $this->host = $host;
        $this->port = $port;
        $this->credentials = $credentials;
        $this->timeoutSeconds = $timeoutSeconds;
        $this->expectedFingerprint = $expectedFingerprint;
        $this->fingerprintFlags = $fingerprintFlags;
        $this->fingerprintEncoding = $fingerprintEncoding;
        $this->knownHostsFile = $knownHostsFile;
        $this->onUnknownHost = $onUnknownHost;
        $this->securityProfile = $securityProfile;

        $this->log('info', 'SSH connect attempt', ['mode' => $credentials->getMode()->name]);

        $this->retry('connect', $this->requireSftp(...), connect: true);

        return $this;
    }

    /**
     * Actual connect machinery, run by {@see retry()} for connect() and for
     * each reconnect. Reads its inputs from the stored connect-args
     * properties, so a reconnect needs no arguments, and assigns $sshSession
     * + $sftp on the instance.
     *
     * A {@see close()} meanwhile, from a signal handler, finds no session to
     * drop. The one opened here is then ended and not assigned: the client
     * is closed, or on the session of a connect() that came after the close().
     *
     * @param int $closes what {@see SftpClient::$closes} was when the session became due
     */
    private function doConnect(int $closes): void
    {
        // Read the connection scope into locals up-front: a connect() in a
        // signal handler replaces it, and a host key must not be checked with
        // the pin or the known_hosts file of another server. The public connect()
        // always sets these before retry() can get here, but we use defensive
        // throws (rather than assert()) so PHPStan can narrow the types.
        $credentials = $this->credentials;
        $host = $this->host;
        $port = $this->port;
        $expectedFingerprint = $this->expectedFingerprint;
        $fingerprintFlags = $this->fingerprintFlags;
        $fingerprintEncoding = $this->fingerprintEncoding;
        $knownHostsFile = $this->knownHostsFile;
        $onUnknownHost = $this->onUnknownHost;
        $requestTimeout = $this->requestTimeout;
        if ($credentials === null || $host === null || $port === null) {
            throw new ConfigurationException('doConnect() called without a prepared connection scope; this is an internal invariant violation.');
        }

        if ($this->timeoutSeconds !== null) {
            TcpProbe::check($host, $port, $this->timeoutSeconds);
        }

        $methods = $this->securityProfile?->toMethodsArray();
        if ($this->securityProfile === SecurityProfile::Legacy) {
            $this->log('notice', 'SSH SecurityProfile::Legacy in use — weak algorithms permitted', [
                'profile' => 'Legacy',
            ]);
        }

        $session = $this->ssh2->connect($host, $port, $methods);
        if ($session === false) {
            $this->log('error', 'SSH connect failed (transport)');

            throw new ConnectionException(\sprintf('Could not connect to %s:%d.', $host, $port));
        }
        if ($requestTimeout !== null) {
            $this->ssh2->setTimeout($session, $requestTimeout);
        }
        if ($closes !== $this->closes) {
            // Before the host key check and the login: neither is due any more.
            $this->ssh2->disconnect($session);

            return;
        }

        if ($expectedFingerprint !== null) {
            $actual = $this->ssh2->fingerprint($session, $fingerprintFlags);
            if ($actual === false) {
                $this->ssh2->disconnect($session);
                $this->log('error', 'Host key fingerprint unreadable');

                throw new ConnectionException(\sprintf(
                    'Could not read host key fingerprint for %s:%d.',
                    $host,
                    $port,
                ));
            }
            // ext-ssh2 writes hex in upper case; raw digests compare as bytes.
            $raw = $fingerprintEncoding === FingerprintEncoding::Raw;
            if (! $raw) {
                $actual = strtolower($actual);
            }
            if (! hash_equals($expectedFingerprint, $actual)) {
                $this->ssh2->disconnect($session);
                // Only hex reaches the log and the message: a raw digest is binary.
                $expectedHex = $raw ? bin2hex($expectedFingerprint) : $expectedFingerprint;
                $actualHex = $raw ? bin2hex($actual) : $actual;
                $this->log('error', 'Host key fingerprint mismatch', [
                    'expected' => $expectedHex,
                    'actual' => $actualHex,
                ]);

                throw new HostKeyVerificationException(\sprintf(
                    'Host key fingerprint mismatch for %s:%d (expected %s, got %s).',
                    $host,
                    $port,
                    $expectedHex,
                    $actualHex,
                ));
            }
        }

        if ($knownHostsFile !== null) {
            $this->verifyAgainstKnownHosts($session, $host, $port, $knownHostsFile, $onUnknownHost);
        }

        $this->authorize($session, $credentials, $requestTimeout);

        $sftp = $this->ssh2->sftp($session);
        if ($sftp === false) {
            $this->ssh2->disconnect($session);
            $this->log('error', 'SFTP subsystem initialisation failed');

            throw new ConnectionException('Could not initialise SFTP subsystem.');
        }

        // In this order: PHP runs a signal handler at a jump or a call, and
        // there is none between the comparison and the assignments.
        if ($closes === $this->closes) {
            $this->sshSession = $session;
            $this->sftp = $sftp;
            $this->sessionTimeout = $requestTimeout;
            $this->loginDirectory = null;
            $this->log('info', 'SSH connect ok');

            return;
        }

        $this->ssh2->disconnect($session);
    }

    /**
     * Check the shape of an `expectedFingerprint` and bring it to the form
     * {@see doConnect()} compares:
     *
     *  - `Hex`: letter case does not matter, and `:` separators and one
     *    leading label of the chosen algorithm (`MD5:`, `SHA1:`, `SHA256:`)
     *    are dropped. What is left must be exactly 32, 40 or 64 hex digits
     *    (MD5, SHA-1, SHA-256). Returned in lower case.
     *  - `Raw`: exactly 16, 20 or 32 bytes, returned as given (compared byte
     *    for byte, no case folding).
     *
     * OpenSSH's own `SHA256:<base64>` form (`ssh-keygen -l`) is not hex and
     * is refused with a message that says so.
     *
     * @throws ConfigurationException a pin of any other shape
     */
    private static function normaliseExpectedFingerprint(
        string $pin,
        FingerprintAlgorithm $algorithm,
        FingerprintEncoding $encoding,
    ): string {
        [$bytes, $label] = match ($algorithm) {
            FingerprintAlgorithm::Md5 => [16, 'MD5:'],
            FingerprintAlgorithm::Sha1 => [20, 'SHA1:'],
            FingerprintAlgorithm::Sha256 => [32, 'SHA256:'],
        };

        if ($encoding === FingerprintEncoding::Raw) {
            if (\strlen($pin) !== $bytes) {
                throw new ConfigurationException(\sprintf(
                    'A raw %s host key fingerprint (FingerprintEncoding::Raw) is %d bytes; the expected fingerprint is %d.',
                    $algorithm->name,
                    $bytes,
                    \strlen($pin),
                ));
            }

            return $pin;
        }

        $unlabelled = stripos($pin, $label) === 0 ? substr($pin, \strlen($label)) : $pin;
        $hex = strtolower(str_replace(':', '', $unlabelled));
        if (preg_match('/\A[0-9a-f]{' . 2 * $bytes . '}\z/', $hex) === 1) {
            return $hex;
        }

        $decoded = base64_decode($unlabelled, true);
        if ($decoded !== false && \strlen($decoded) === $bytes) {
            throw new ConfigurationException(\sprintf(
                'The expected %s host key fingerprint is in the base64 form OpenSSH prints ("%s..." from ssh-keygen -l); '
                . 'pass the %d hex digits of the digest instead.',
                $algorithm->name,
                $label,
                2 * $bytes,
            ));
        }

        throw new ConfigurationException(\sprintf(
            'The expected %s host key fingerprint (FingerprintEncoding::Hex) must be %d hex digits '
            . '(":" separators and a leading "%s" label are allowed); %s.',
            $algorithm->name,
            2 * $bytes,
            $label,
            preg_match('/\A[0-9a-f]*\z/', $hex) === 1
                ? \sprintf('the given one has %d', \strlen($hex))
                : 'the given one holds characters that are not hex digits',
        ));
    }

    /** {@inheritDoc} */
    public function close(): self
    {
        ++$this->closes;
        $session = $this->sshSession;
        if ($session === null) {
            return $this;
        }

        $this->log('debug', 'SSH disconnect');

        $this->sftp = null;
        $this->sshSession = null;
        $this->closedSessions[] = [$session, [
            'correlation_id' => $this->correlationId,
            'host' => $this->host,
            'port' => $this->port,
        ]];
        $this->correlationId = null;
        $this->host = null;
        $this->port = null;

        if ($this->callsRunning === 0) {
            $this->endClosedSessions();
        }

        return $this;
    }

    /**
     * Ends the sessions {@see close()} has dropped. Never while a call runs:
     * a progress listener or a signal handler can call close() with a stream
     * of the session open or a request over it still to come, and ext-ssh2
     * before 1.6.0 crashes PHP at the next use of the session. Dropping the
     * handles is not enough either: those versions keep a reference to the
     * session for every `stat()` of an `ssh2.sftp://` path, and it would stay
     * on the server until PHP ends.
     */
    private function endClosedSessions(): void
    {
        // Before the disconnects: a handle would outlive its session.
        foreach ($this->silentSftps as $key => $silent) {
            if ($silent !== $this->sftp) {
                unset($this->silentSftps[$key]);
            }
        }
        while (($closed = array_shift($this->closedSessions)) !== null) {
            [$session, $scope] = $closed;

            try {
                $this->ssh2->disconnect($session);
            } catch (\Throwable $e) {
                // Best-effort: the peer may already be gone. Suppressing here is intentional;
                // every other error path in this class surfaces the failure. Log at
                // warning so unexpected disconnects are visible in aggregation.
                $this->log('warning', 'SSH disconnect threw (peer likely already gone)', [
                    ...$scope,
                    'exception' => $e::class,
                    'reason' => $e->getMessage(),
                ]);
            }
        }
    }

    /** {@inheritDoc} */
    public function download(
        string $remoteFilePath,
        ?string $localFileName = null,
        ?ProgressListenerInterface $progress = null,
    ): self {
        PathValidator::validateRemotePath($remoteFilePath);

        $this->retry(
            'download',
            fn(): true => $this->doDownload($remoteFilePath, $localFileName, $progress),
        );

        return $this;
    }

    /**
     * The actual download body, wrapped by {@see download()} in the retry
     * loop. Opens the remote SFTP stream, copies into `$localFileName`
     * (or the remote basename under `$localPrefix`), and optionally
     * verifies the size + checksum.
     *
     * Returns `true` so the closure passed to {@see retry()} has a value.
     */
    private function doDownload(
        string $remoteFilePath,
        ?string $localFileName,
        ?ProgressListenerInterface $progress,
    ): true {
        $sftp = $this->requireSftp();

        $savePath = $this->prefixedLocal($localFileName ?? pathinfo($remoteFilePath, PATHINFO_BASENAME));

        $remoteUri = $this->remoteStreamUri($sftp, $remoteFilePath);

        $remoteSize = $this->statSize($remoteFilePath);
        if ($remoteSize === null) {
            throw new TransferException('Remote file does not exist or no permissions to read: ' . $remoteFilePath);
        }

        $this->log('debug', 'SFTP download start', [
            'remote' => $remoteFilePath,
            'local' => $savePath,
            'size' => $remoteSize,
        ]);
        $started = microtime(true);
        $progress?->started('download', $remoteSize);

        try {
            $this->requireSftp(); // the listener can have closed the client
            $remoteStream = $this->ask($sftp, static fn(): mixed => @fopen($remoteUri, 'rb'));
            if ($remoteStream === false) {
                throw new TransferException('Unable to open remote file: ' . $remoteFilePath);
            }

            try {
                $localStream = @fopen($savePath, 'wb');
                if ($localStream === false) {
                    throw new TransferException('Unable to open local file for writing: ' . $savePath);
                }

                try {
                    $this->copy(
                        $sftp,
                        $remoteStream,
                        $localStream,
                        $progress,
                        'Failed to copy remote stream to local file: ' . $savePath,
                        upload: false,
                    );
                } finally {
                    fclose($localStream);
                }
            } finally {
                fclose($remoteStream);
            }

            if ($this->fileSizeVerificationEnabled) {
                clearstatcache(true, $savePath);
                $localSize = filesize($savePath);
                if ($localSize !== $remoteSize) {
                    throw new TransferException(\sprintf(
                        'File size mismatch after download of %s: remote=%d, local=%d',
                        $remoteFilePath,
                        $remoteSize,
                        $localSize,
                    ));
                }
            }
            $this->verifyRemoteHash($savePath, $remoteFilePath);
        } catch (\Throwable $e) {
            $progress?->failed($e);

            throw $e;
        }

        $progress?->completed($remoteSize);
        $this->log('info', 'SFTP download ok', [
            'remote' => $remoteFilePath,
            'local' => $savePath,
            'bytes' => $remoteSize,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
        ]);

        return true;
    }

    /** {@inheritDoc} */
    public function upload(
        string $localFilePath,
        ?string $remoteFileName = null,
        ?ProgressListenerInterface $progress = null,
    ): self {
        $this->retryUpload('upload', fn(): int|false => $this->doUpload($localFilePath, $remoteFileName, $progress));

        return $this;
    }

    /**
     * The actual upload body, which {@see upload()} and
     * {@see uploadDirectory()} run in the retry loop.
     * Honors {@see $atomicUploads} (writes to `.partial-{uuid}`, then
     * renames onto `$finalPath`); on failure deletes the partial (see
     * {@see cleanupPartial()}) and rethrows so {@see retry()} can decide
     * whether to retry.
     *
     * @param bool $mayReplace whether an entry that the rename finds at
     *        `$finalPath` may be replaced
     * @return int<0, max>|false the number of bytes sent, or false when
     *        `$mayReplace` is false and such an entry is there: it was left
     *        alone, the partial is deleted and the listener was told
     *        `failed()`. Only an atomic upload can tell.
     */
    private function doUpload(
        string $localFilePath,
        ?string $remoteFileName,
        ?ProgressListenerInterface $progress,
        bool $mayReplace = true,
    ): int|false {
        $sftp = $this->requireSftp();

        if (! is_file($localFilePath)) {
            throw new TransferException('Local file does not exist or is not readable: ' . $localFilePath);
        }

        $finalPath = PathValidator::joinRemote(
            $this->remotePrefix,
            $remoteFileName ?? pathinfo($localFilePath, PATHINFO_BASENAME),
        );

        // Atomic write: stream the bytes into a hidden `.partial-{uuid}`
        // sibling, then ssh2_sftp_rename the partial onto the final path.
        // On any failure between fopen and rename, the partial is deleted so
        // the directory doesn't accumulate half-written files. A dead session
        // cannot delete it: retryUpload() does that on the next attempt.
        $useAtomic = $this->atomicUploads;
        $writePath = $useAtomic
            ? StreamCopier::partialPath($finalPath, 'partial-' . bin2hex(random_bytes(4)))
            : $finalPath;
        $remoteUri = $this->remoteStreamUri($sftp, $writePath);

        $localSize = filesize($localFilePath);
        $this->log('debug', 'SFTP upload start', [
            'local' => $localFilePath,
            'remote' => $finalPath,
            'size' => $localSize === false ? null : $localSize,
            'atomic' => $useAtomic,
        ]);
        $started = microtime(true);
        // filesize() returns false on stat failure (e.g., race); fall back to
        // unknown total rather than passing a negative sentinel to the listener.
        $startedSize = $localSize === false ? null : max(0, $localSize);
        $progress?->started('upload', $startedSize);

        $placed = true;

        try {
            $this->requireSftp(); // the listener can have closed the client
            $localStream = @fopen($localFilePath, 'rb');
            if ($localStream === false) {
                throw new TransferException('Unable to open local file for reading: ' . $localFilePath);
            }

            try {
                $remoteStream = $this->ask($sftp, static fn(): mixed => @fopen($remoteUri, 'wb'));
                if ($remoteStream === false) {
                    throw new TransferException('Unable to open remote file for writing: ' . $writePath);
                }

                try {
                    $sent = $this->copy(
                        $sftp,
                        $localStream,
                        $remoteStream,
                        $progress,
                        'Failed to copy local stream to remote file: ' . $writePath,
                        upload: true,
                    );
                } finally {
                    fclose($remoteStream);
                }
            } finally {
                fclose($localStream);
            }

            if ($this->fileSizeVerificationEnabled) {
                $localSize = filesize($localFilePath);
                $remoteSize = $this->statSize($writePath);
                if ($localSize !== $remoteSize) {
                    throw new TransferException(\sprintf(
                        'File size mismatch after upload of %s: local=%d, remote=%d',
                        $localFilePath,
                        $localSize,
                        $remoteSize ?? -1,
                    ));
                }
            }

            // Compared before the rename: a file that fails is never moved
            // onto the destination. With atomic uploads off, $writePath is
            // the destination.
            $this->verifyRemoteHash($localFilePath, $finalPath, $writePath);

            if ($useAtomic) {
                $placed = $this->renameIntoPlace($writePath, $finalPath, $mayReplace);
            }
        } catch (\Throwable $e) {
            $progress?->failed($e);
            if ($useAtomic) {
                $this->cleanupPartial($writePath);
            }

            throw $e;
        }

        // Outside the try: a listener that throws here must not be told twice.
        if (! $placed) {
            $this->cleanupPartial($writePath);
            $progress?->failed(new RemoteFilesystemException(
                'Did not move the upload into place at ' . $finalPath . ': the destination exists',
            ));

            return false;
        }

        $progress?->completed($startedSize ?? 0);
        $this->log('info', 'SFTP upload ok', [
            'local' => $localFilePath,
            'remote' => $finalPath,
            'bytes' => $startedSize,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
            'atomic' => $useAtomic,
        ]);

        return $sent;
    }

    /** {@inheritDoc} */
    public function uploadStream(
        mixed $stream,
        string $remoteFilePath,
        ?int $expectedSize = null,
        ?ProgressListenerInterface $progress = null,
    ): self {
        if (! is_resource($stream)) {
            throw new ConfigurationException('uploadStream(): $stream must be an open resource.');
        }
        if ($expectedSize !== null && $expectedSize < 0) {
            throw new ConfigurationException(\sprintf(
                'uploadStream(): $expectedSize must be >= 0; got %d.',
                $expectedSize,
            ));
        }
        $start = ftell($stream);
        $copyBegan = false;
        $this->retryUpload(
            'uploadStream',
            function () use ($stream, $remoteFilePath, $expectedSize, $progress, &$copyBegan): true {
                return $this->doUploadStream($stream, $remoteFilePath, $expectedSize, $progress, $copyBegan);
            },
            function () use ($stream, $start, &$copyBegan): bool {
                return self::rewindForRetry($stream, $start, $copyBegan, false);
            },
        );

        return $this;
    }

    /**
     * @param resource $stream
     * @param int<0, max>|null $expectedSize
     * @param bool $copyBegan set to true once the copy from `$stream` starts
     */
    private function doUploadStream(
        mixed $stream,
        string $remoteFilePath,
        ?int $expectedSize,
        ?ProgressListenerInterface $progress,
        bool &$copyBegan,
    ): true {
        $sftp = $this->requireSftp();

        $finalPath = PathValidator::joinRemote($this->remotePrefix, $remoteFilePath);

        $useAtomic = $this->atomicUploads;
        $writePath = $useAtomic
            ? StreamCopier::partialPath($finalPath, 'partial-' . bin2hex(random_bytes(4)))
            : $finalPath;
        $remoteUri = $this->remoteStreamUri($sftp, $writePath);

        $this->log('debug', 'SFTP upload-stream start', [
            'remote' => $finalPath,
            'expected_size' => $expectedSize,
            'atomic' => $useAtomic,
        ]);
        $started = microtime(true);
        $progress?->started('uploadStream', $expectedSize);

        $copied = 0;

        try {
            $this->requireSftp(); // the listener can have closed the client
            $remoteStream = $this->ask($sftp, static fn(): mixed => @fopen($remoteUri, 'wb'));
            if ($remoteStream === false) {
                throw new TransferException('Unable to open remote file for writing: ' . $writePath);
            }

            try {
                $copyBegan = true;
                $copied = $this->copy(
                    $sftp,
                    $stream,
                    $remoteStream,
                    $progress,
                    'Failed to copy local stream to remote file: ' . $writePath,
                    upload: true,
                );
            } finally {
                fclose($remoteStream);
            }

            if ($expectedSize !== null && $copied !== $expectedSize) {
                throw new TransferException(\sprintf(
                    'Stream length mismatch after upload of %s: expected=%d, copied=%d',
                    $finalPath,
                    $expectedSize,
                    $copied,
                ));
            }

            if ($useAtomic) {
                $this->renameIntoPlace($writePath, $finalPath);
            }
        } catch (\Throwable $e) {
            $progress?->failed($e);
            if ($useAtomic) {
                $this->cleanupPartial($writePath);
            }

            throw $e;
        }

        $progress?->completed($copied);
        $this->log('info', 'SFTP upload-stream ok', [
            'remote' => $finalPath,
            'bytes' => $copied,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
            'atomic' => $useAtomic,
        ]);

        return true;
    }

    /**
     * @return int<0, max>
     */
    public function downloadStream(
        string $remoteFilePath,
        mixed $stream,
        ?ProgressListenerInterface $progress = null,
    ): int {
        PathValidator::validateRemotePath($remoteFilePath);
        if (! is_resource($stream)) {
            throw new ConfigurationException('downloadStream(): $stream must be an open resource.');
        }

        $start = ftell($stream);
        $copyBegan = false;
        // Every write to a stream opened in append mode goes to its end,
        // wherever it was sought to: such a sink cannot go back.
        $appends = str_contains(stream_get_meta_data($stream)['mode'], 'a');

        return $this->retry(
            'downloadStream',
            function () use ($remoteFilePath, $stream, $progress, &$copyBegan): int {
                return $this->doDownloadStream($remoteFilePath, $stream, $progress, $copyBegan);
            },
            function () use ($stream, $start, &$copyBegan, $appends): bool {
                return self::rewindForRetry($stream, $start, $copyBegan, $appends);
            },
        );
    }

    /**
     * Puts the caller's stream of {@see uploadStream()} or
     * {@see downloadStream()} back where the call found it, so that a
     * retry reads (or writes) it from there again. The stream is the one
     * part of the transfer an attempt cannot open again.
     *
     * A stream the copy never reached (the remote file would not open),
     * or one still at `$start` (the failed attempt read or wrote no
     * byte), is not sought, so a stream that cannot seek is still retried
     * then: even a seek to its current position fails on such a stream.
     * PHP gives a pipe no position (`ftell()` is false), so a pipe the
     * copy reached is never retried.
     *
     * @param resource $stream
     * @param bool $copyBegan whether an attempt's copy reached `$stream`
     * @param bool $appends `$stream` is a sink opened in append mode,
     *                      which writes at its end after any seek
     * @return bool false when the retry must not run: the stream moved
     *              (or its position is unknown) and cannot seek back
     */
    private static function rewindForRetry(mixed $stream, int|false $start, bool $copyBegan, bool $appends): bool
    {
        if (! $copyBegan) {
            return true;
        }
        if ($start === false) {
            return false;
        }
        if (ftell($stream) === $start) {
            return true;
        }

        // `@`: fseek() on a stream that cannot seek (an HTTP or S3 body, a
        // socket) raises "Stream does not support seeking". Its -1 is the
        // signal: the caller then gets the attempt's own exception.
        return ! $appends && @fseek($stream, $start) === 0;
    }

    /**
     * @param resource $stream
     * @param bool $copyBegan set to true once the copy into `$stream` starts
     * @return int<0, max>
     */
    private function doDownloadStream(
        string $remoteFilePath,
        mixed $stream,
        ?ProgressListenerInterface $progress,
        bool &$copyBegan,
    ): int {
        $sftp = $this->requireSftp();

        $remoteSize = $this->statSize($remoteFilePath);
        if ($remoteSize === null) {
            throw new TransferException('Remote file does not exist or no permissions to read: ' . $remoteFilePath);
        }

        $remoteUri = $this->remoteStreamUri($sftp, $remoteFilePath);
        $this->log('debug', 'SFTP download-stream start', [
            'remote' => $remoteFilePath,
            'size' => $remoteSize,
        ]);
        $started = microtime(true);
        $progress?->started('downloadStream', $remoteSize);

        $copied = 0;

        try {
            $this->requireSftp(); // the listener can have closed the client
            $remoteStream = $this->ask($sftp, static fn(): mixed => @fopen($remoteUri, 'rb'));
            if ($remoteStream === false) {
                throw new TransferException('Unable to open remote file: ' . $remoteFilePath);
            }

            try {
                $copyBegan = true;
                $copied = $this->copy(
                    $sftp,
                    $remoteStream,
                    $stream,
                    $progress,
                    'Failed to copy remote stream to caller stream for: ' . $remoteFilePath,
                    upload: false,
                );
            } finally {
                fclose($remoteStream);
            }
        } catch (\Throwable $e) {
            $progress?->failed($e);

            throw $e;
        }

        $progress?->completed($copied);
        $this->log('info', 'SFTP download-stream ok', [
            'remote' => $remoteFilePath,
            'bytes' => $copied,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
        ]);

        return $copied;
    }

    /** {@inheritDoc} */
    public function resumeUpload(
        string $localFilePath,
        string $remoteFileName,
        ?int $offset = null,
        ?ProgressListenerInterface $progress = null,
    ): self {
        $this->retryUpload(
            'resumeUpload',
            fn(): true => $this->doResumeUpload($localFilePath, $remoteFileName, $offset, $progress),
        );

        return $this;
    }

    /**
     * The resume-upload body, wrapped by {@see resumeUpload()} in the
     * retry loop. Auto-detects the partial size when `$offset` is null,
     * appends from there to the deterministic `.{basename}.resume`
     * sibling, and renames onto the final path. With an offset above 0
     * the open partial must reach it and be no longer than the local
     * file; a server that answers no stat of the open file is not
     * checked. Failures leave the partial in place so the next attempt
     * can resume, except a checksum mismatch, which deletes it.
     */
    private function doResumeUpload(
        string $localFilePath,
        string $remoteFileName,
        ?int $offset,
        ?ProgressListenerInterface $progress,
    ): true {
        $sftp = $this->requireSftp();

        // A cached size would refuse the partial of a file that has grown
        // since, and accept the longer one of a file that has shrunk.
        clearstatcache(true, $localFilePath);
        if (! is_file($localFilePath)) {
            throw new TransferException('Local file does not exist or is not readable: ' . $localFilePath);
        }

        $finalPath = PathValidator::joinRemote($this->remotePrefix, $remoteFileName);
        // Deterministic partial name — caller can call resumeUpload() again with
        // the same args and the auto-offset path will find what's there.
        $partialPath = StreamCopier::partialPath($finalPath, 'resume');
        $partialUri = $this->remoteStreamUri($sftp, $partialPath);

        // Auto-detect: if the caller didn't tell us where to resume from, look
        // at the existing partial. Missing → start at 0 (this becomes a fresh
        // upload).
        if ($offset === null) {
            $stat = $this->ask($sftp, fn(): array|false => $this->ssh2->sftpStat($sftp, $partialPath));
            $offset = ($stat !== false && isset($stat['size'])) ? $stat['size'] : 0;
        }
        if ($offset < 0) {
            throw new ConfigurationException(\sprintf('Resume offset must be >= 0; got %d.', $offset));
        }

        $localSize = filesize($localFilePath);
        if ($localSize !== false && $offset > $localSize) {
            throw new ConfigurationException(\sprintf(
                'Resume offset %d exceeds local file size %d for %s.',
                $offset,
                $localSize,
                $localFilePath,
            ));
        }

        // filesize() returns false on stat failure; fall back to unknown total.
        $startedSize = $localSize === false ? null : max(0, $localSize);
        $this->log('debug', 'SFTP resume upload start', [
            'local' => $localFilePath,
            'remote' => $finalPath,
            'partial' => $partialPath,
            'offset' => $offset,
            'size' => $startedSize,
        ]);
        $started = microtime(true);
        $progress?->started('resumeUpload', $startedSize);

        // NOTE: deliberately no partial-unlink in this catch arm. Resume
        // failures must preserve the partial so the next resumeUpload()
        // call can pick up where this attempt left off. A checksum
        // mismatch deletes it before it gets here.
        try {
            $this->requireSftp(); // the listener can have closed the client
            $localStream = @fopen($localFilePath, 'rb');
            if ($localStream === false) {
                throw new TransferException('Unable to open local file for reading: ' . $localFilePath);
            }

            try {
                if ($offset > 0) {
                    StreamCopier::seekOrThrow($localStream, $offset, 'local file', $localFilePath);
                }

                // Open the partial preserving existing bytes when resuming,
                // and create-or-truncate when starting fresh. libssh2's SFTP
                // wrapper accepts mode `ab` for open but its fwrite returns
                // false on append, so we use `r+b` + explicit seek when
                // $offset > 0 (preserves the bytes, no zero-padding) and
                // `wb` when $offset == 0 (fresh partial, overwrites any
                // stale one from a previous attempt).
                $partialMode = $offset > 0 ? 'r+b' : 'wb';
                $remoteStream = $this->ask($sftp, static fn(): mixed => @fopen($partialUri, $partialMode));
                if ($remoteStream === false) {
                    throw new TransferException('Unable to open remote file for writing: ' . $partialPath);
                }

                try {
                    if ($offset > 0) {
                        // A write past the partial's end leaves zero bytes in
                        // the gap, and bytes past the local file's end stay in
                        // the partial: the rename would put either on the
                        // destination. ext-ssh2 answers false when the server
                        // refuses the stat and when the session is dead. The
                        // resume then goes on unchecked; where bytes are left
                        // to copy, a dead session fails the write, which is
                        // retried.
                        $partialStat = $this->ask($sftp, static fn(): array|false => fstat($remoteStream));
                        if ($partialStat !== false) {
                            if ($offset > $partialStat['size']) {
                                throw new ConfigurationException(\sprintf(
                                    'Resume offset %d exceeds remote partial size %d for %s.',
                                    $offset,
                                    $partialStat['size'],
                                    $partialPath,
                                ));
                            }
                            if ($localSize !== false && $partialStat['size'] > $localSize) {
                                throw new ConfigurationException(\sprintf(
                                    'Remote partial size %d exceeds local file size %d for %s.'
                                        . ' Offset 0 uploads the file again.',
                                    $partialStat['size'],
                                    $localSize,
                                    $partialPath,
                                ));
                            }
                        }
                        StreamCopier::seekOrThrow($remoteStream, $offset, 'remote partial', $partialPath);
                    }
                    $this->copy(
                        $sftp,
                        $localStream,
                        $remoteStream,
                        $progress,
                        'Failed to copy local stream to remote file: ' . $partialPath,
                        upload: true,
                    );
                } finally {
                    fclose($remoteStream);
                }
            } finally {
                fclose($localStream);
            }

            if ($this->fileSizeVerificationEnabled && $localSize !== false) {
                $partialSize = $this->statSize($partialPath);
                if ($partialSize !== $localSize) {
                    throw new TransferException(\sprintf(
                        'File size mismatch after resume upload of %s: local=%d, partial=%d',
                        $localFilePath,
                        $localSize,
                        $partialSize ?? -1,
                    ));
                }
            }

            // Compared before the rename, with atomic uploads off too: the
            // bytes are in the partial either way. More appending cannot
            // repair a partial that differs, so the next call starts over.
            // A hasher that fails says nothing about it, and it is kept.
            $mismatch = $this->checksumMismatch($localFilePath, $finalPath, $partialPath);
            if ($mismatch !== null) {
                $this->cleanupPartial($partialPath);

                throw $mismatch;
            }

            // A refused rename keeps the partial: the next resumeUpload()
            // call finds it complete and only repeats the rename.
            $this->renameIntoPlace($partialPath, $finalPath);
        } catch (\Throwable $e) {
            $progress?->failed($e);

            throw $e;
        }

        $progress?->completed($startedSize ?? 0);
        $this->log('info', 'SFTP resume upload ok', [
            'local' => $localFilePath,
            'remote' => $finalPath,
            'bytes' => $startedSize,
            'resumed_from' => $offset,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
        ]);

        return true;
    }

    /** {@inheritDoc} */
    public function resumeDownload(
        string $remoteFilePath,
        string $localFileName,
        ?int $offset = null,
        ?ProgressListenerInterface $progress = null,
    ): self {
        PathValidator::validateRemotePath($remoteFilePath);

        $this->retry(
            'resumeDownload',
            fn(): true => $this->doResumeDownload($remoteFilePath, $localFileName, $offset, $progress),
        );

        return $this;
    }

    /**
     * The resume-download body, wrapped by {@see resumeDownload()} in the
     * retry loop. Auto-detects the local file size when `$offset` is null,
     * seeks the remote stream to that offset, cuts a longer local file back
     * to it and appends from there. Copies nothing when the offset and the
     * local size both equal the remote size and the local file exists; a
     * remote hasher still compares the two, and a mismatch throws.
     */
    private function doResumeDownload(
        string $remoteFilePath,
        string $localFileName,
        ?int $offset,
        ?ProgressListenerInterface $progress,
    ): true {
        $sftp = $this->requireSftp();

        $savePath = $this->prefixedLocal($localFileName);
        $remoteSize = $this->statSize($remoteFilePath);
        if ($remoteSize === null) {
            throw new TransferException('Remote file does not exist or no permissions to read: ' . $remoteFilePath);
        }

        // Read for explicit offsets too: a longer file has to be cut and a
        // shorter one refused, and a stale stat cache would hide either.
        clearstatcache(true, $savePath);
        $localSize = is_file($savePath) ? (int) filesize($savePath) : 0;
        $offset ??= $localSize;
        if ($offset < 0) {
            throw new ConfigurationException(\sprintf('Resume offset must be >= 0; got %d.', $offset));
        }
        if ($offset > $remoteSize) {
            throw new ConfigurationException(\sprintf(
                'Resume offset %d exceeds remote file size %d for %s.',
                $offset,
                $remoteSize,
                $remoteFilePath,
            ));
        }
        if ($offset > $localSize) {
            throw new ConfigurationException(\sprintf(
                'Resume offset %d exceeds local file size %d for %s.',
                $offset,
                $localSize,
                $savePath,
            ));
        }

        $this->log('debug', 'SFTP resume download start', [
            'remote' => $remoteFilePath,
            'local' => $savePath,
            'offset' => $offset,
            'size' => $remoteSize,
        ]);
        $started = microtime(true);

        if ($offset === $remoteSize && $localSize === $remoteSize && is_file($savePath)) {
            // Already complete on disk: nothing to copy, so a resume call is
            // safe when callers retry. A remote hasher still compares the
            // digests, because an earlier call may have left a file that
            // differs. is_file() is here because a missing file counts as
            // size 0, and an empty remote file still has to be created.
            $progress?->started('resumeDownload', $remoteSize);

            try {
                $this->verifyRemoteHash($savePath, $remoteFilePath);
            } catch (\Throwable $e) {
                $progress?->failed($e);

                throw $e;
            }
            $progress?->completed($remoteSize);
            $this->log('info', 'SFTP resume download noop', [
                'remote' => $remoteFilePath,
                'local' => $savePath,
                'bytes' => $remoteSize,
            ]);

            return true;
        }

        $progress?->started('resumeDownload', $remoteSize);

        try {
            $this->requireSftp(); // the listener can have closed the client
            $remoteUri = $this->remoteStreamUri($sftp, $remoteFilePath);
            $remoteStream = $this->ask($sftp, static fn(): mixed => @fopen($remoteUri, 'rb'));
            if ($remoteStream === false) {
                throw new TransferException('Unable to open remote file: ' . $remoteFilePath);
            }

            try {
                if ($offset > 0) {
                    StreamCopier::seekOrThrow($remoteStream, $offset, 'remote stream', $remoteFilePath);
                }

                $localStream = @fopen($savePath, $offset > 0 ? 'ab' : 'wb');
                if ($localStream === false) {
                    throw new TransferException('Unable to open local file for writing: ' . $savePath);
                }

                try {
                    // 'ab' also opens a destination that refuses every `+`
                    // mode. It writes at the end of the file, so a longer one
                    // is cut back to the offset first. The `@` drops the
                    // warning for a stream that cannot be truncated: the false
                    // return becomes the exception, which is not retryable.
                    if ($offset > 0 && $localSize > $offset && ! @ftruncate($localStream, $offset)) {
                        throw new TransferException(\sprintf(
                            'Could not truncate the local file to resume offset %d: %s',
                            $offset,
                            $savePath,
                        ));
                    }
                    $this->copy(
                        $sftp,
                        $remoteStream,
                        $localStream,
                        $progress,
                        'Failed to copy remote stream to local file: ' . $savePath,
                        upload: false,
                    );
                } finally {
                    fclose($localStream);
                }
            } finally {
                fclose($remoteStream);
            }

            if ($this->fileSizeVerificationEnabled) {
                clearstatcache(true, $savePath);
                $localSize = filesize($savePath);
                if ($localSize !== $remoteSize) {
                    throw new TransferException(\sprintf(
                        'File size mismatch after resume download of %s: remote=%d, local=%d',
                        $remoteFilePath,
                        $remoteSize,
                        $localSize,
                    ));
                }
            }
            $this->verifyRemoteHash($savePath, $remoteFilePath);
        } catch (\Throwable $e) {
            $progress?->failed($e);

            throw $e;
        }

        $progress?->completed($remoteSize);
        $this->log('info', 'SFTP resume download ok', [
            'remote' => $remoteFilePath,
            'local' => $savePath,
            'bytes' => $remoteSize,
            'resumed_from' => $offset,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
        ]);

        return true;
    }

    /**
     * Best-effort delete of a partial file left behind by a failed upload.
     * It never throws: that would mask the upload failure that led here. A
     * partial that is still on a live server is logged at warning. One whose
     * session is dead goes to {@see $partialsLeft}, for
     * {@see retryUpload()} to delete or log.
     * The handle is asked for here: a remote hasher may have reconnected
     * since the upload began.
     */
    private function cleanupPartial(string $partialPath): void
    {
        try {
            $sftp = $this->requireSftp();
            // ext-ssh2 answers false to a refused delete, to a file that is
            // not there (its open was refused) and on a dead session.
            if ($this->ask($sftp, fn(): bool => $this->ssh2->sftpUnlink($sftp, $partialPath))
                || $this->statRemote($partialPath) === false) {
                return;
            }
            $reason = 'the server refused to delete it';
        } catch (ConnectionException) {
            $this->partialsLeft[] = $partialPath;

            return;
        } catch (\Throwable $e) {
            $reason = $e->getMessage();
        }
        $this->logPartialLeft($partialPath, $reason);
    }

    private function logPartialLeft(string $partialPath, string $reason): void
    {
        $this->log('warning', 'SFTP partial cleanup failed', ['partial' => $partialPath, 'reason' => $reason]);
    }

    /**
     * {@see retry()} for an upload that writes a partial. A partial whose
     * session died is deleted on the next attempt, before that attempt sends
     * anything: on a full quota it takes the space the attempt needs. When no
     * attempt follows, it stays on the server and is logged.
     *
     * @template T
     * @param \Closure(): T $operation
     * @param (\Closure(): bool)|null $mayRetry see {@see retry()}
     * @return T
     */
    private function retryUpload(string $opName, \Closure $operation, ?\Closure $mayRetry = null): mixed
    {
        try {
            return $this->retry($opName, function () use ($operation): mixed {
                foreach ($this->takePartialsLeft() as $partialPath) {
                    $this->cleanupPartial($partialPath);
                }

                return $operation();
            }, $mayRetry);
        } finally {
            foreach ($this->takePartialsLeft() as $partialPath) {
                $this->logPartialLeft($partialPath, 'the session dropped before it was deleted');
            }
        }
    }

    /**
     * Empties {@see $partialsLeft}: a delete that finds the session dead
     * again puts its partial back.
     *
     * @return list<string> what it held
     */
    private function takePartialsLeft(): array
    {
        $partials = $this->partialsLeft;
        $this->partialsLeft = [];

        return $partials;
    }

    /**
     * Rename a finished partial onto `$finalPath`, replacing a regular file
     * that is already there, unless `$mayReplace` is false.
     *
     * A plain SFTP rename comes first and is all a new path costs. Servers
     * on SFTP version 3, OpenSSH's sftp-server among them, refuse it when
     * the target exists, and ext-ssh2 cannot send the
     * `posix-rename@openssh.com` request that would replace in place. So
     * when that rename fails and the destination is a regular file, the
     * file is moved to a hidden `.{basename}.backup-{hex}` sibling, the
     * partial is renamed into place and the backup is deleted. When the
     * second rename fails, the backup is moved back. A directory or any
     * other non-regular entry at the destination is never moved.
     *
     * Every failure throws a {@see TransferException} whose message holds
     * none of {@see RetryClassifier::RETRYABLE_TRANSFER_MESSAGE_FRAGMENTS}:
     * a refused rename is the server's answer, and sending the file again
     * does not change it. The exception to that: a session that dropped at
     * the first rename is a {@see ConnectionException}, which is retried.
     *
     * A drop at a later rename stays a {@see TransferException}, because a
     * retry would hide the backup's path from the caller. Its message names
     * both places, because the server may have made that rename or not.
     *
     * @param bool $mayReplace whether an entry at the destination may be replaced
     * @return bool true when the partial is at `$finalPath`; false when the
     *        first rename was refused, something is at the destination and
     *        `$mayReplace` is false: nothing was moved
     * @throws TransferException
     * @throws ConnectionException
     */
    private function renameIntoPlace(string $partialPath, string $finalPath, bool $mayReplace = true): bool
    {
        // Not the caller's handle: a remote hasher may have reconnected.
        $sftp = $this->requireSftp();

        // Kept in a variable: the same call is made again below, and PHPStan
        // would otherwise carry this result over to it.
        $renamed = $this->ask($sftp, fn(): bool => $this->ssh2->sftpRename($sftp, $partialPath, $finalPath));
        if ($renamed) {
            return true;
        }

        $failure = 'Could not move the upload into place at ' . $finalPath
            . ': rename of partial ' . $partialPath . ' failed';

        $stat = $this->statRemote($finalPath);
        if ($stat === false) {
            throw new TransferException($failure . ', and the destination does not exist');
        }
        if (! $mayReplace) {
            return false;
        }
        if ((($stat['mode'] ?? 0) & 0o170000) !== 0o100000) {
            throw new TransferException($failure . '; the destination is not a regular file and was left alone');
        }

        $backupPath = StreamCopier::partialPath($finalPath, 'backup-' . bin2hex(random_bytes(4)));
        // Holds whichever rename was lost, and whether the server made it or not.
        $dropped = $failure . '; the session dropped while the existing file was being replaced. If ' . $backupPath
            . ' exists it is the original, and a file at ' . $finalPath . ' is the new one;'
            . ' otherwise the original is at ' . $finalPath;
        if (! $this->ask($sftp, fn(): bool => $this->ssh2->sftpRename($sftp, $finalPath, $backupPath))) {
            throw new TransferException($this->answers($sftp)
                ? $failure . '; moving the existing file aside failed too, nothing was replaced'
                : $dropped);
        }

        if (! $this->ask($sftp, fn(): bool => $this->ssh2->sftpRename($sftp, $partialPath, $finalPath))) {
            if ($this->ask($sftp, fn(): bool => $this->ssh2->sftpRename($sftp, $backupPath, $finalPath))) {
                throw new TransferException($failure . ' after the existing file was moved aside; the original was restored');
            }

            // Asked only after the move back failed: a server that refuses
            // REALPATH reads as dropped and can still move the file back.
            throw new TransferException($this->answers($sftp)
                ? $failure . ' after the existing file was moved aside, and moving it back failed too;'
                    . ' the original is at ' . $backupPath
                : $dropped);
        }

        try {
            $removed = $this->ask($sftp, fn(): bool => $this->ssh2->sftpUnlink($sftp, $backupPath));
            $reason = $removed || $this->answers($sftp)
                ? 'the server refused to delete it'
                : 'the session dropped before the server answered';
        } catch (\Throwable $e) {
            $removed = false;
            $reason = $e->getMessage();
        }
        if (! $removed) {
            // The new file is in place: a leftover backup is not a failed upload.
            $this->log('warning', 'SFTP backup cleanup failed', [
                'remote' => $finalPath,
                'backup' => $backupPath,
                'reason' => $reason,
            ]);
        }

        return true;
    }

    /**
     * {@see checksumMismatch()}, throwing the mismatch.
     */
    private function verifyRemoteHash(string $localPath, string $remotePath, ?string $hashedPath = null): void
    {
        $mismatch = $this->checksumMismatch($localPath, $remotePath, $hashedPath);
        if ($mismatch !== null) {
            throw $mismatch;
        }
    }

    /**
     * If a {@see RemoteHasherInterface} is installed, hash both sides
     * and return a {@see TransferException} when they differ. null when
     * they match or no hasher is configured. A digest that cannot be
     * computed is thrown, not returned.
     *
     * Called by upload / resumeUpload before the file is moved onto
     * `$remotePath`, and by download / resumeDownload once it is local:
     * after size verification and before progress `completed()`.
     * `resumeDownload()` also calls it for a file that is already
     * complete, where nothing was copied.
     *
     * @param string $remotePath the file the mismatch message names
     * @param ?string $hashedPath where its bytes are on the server, when
     *        that is not `$remotePath` yet
     */
    private function checksumMismatch(
        string $localPath,
        string $remotePath,
        ?string $hashedPath = null,
    ): ?TransferException {
        $hasher = $this->remoteHasher;
        if ($hasher === null) {
            return null;
        }
        $algo = $hasher->algorithm();

        try {
            $localHex = @hash_file($algo, $localPath);
        } catch (\ValueError $e) {
            // PHP 8 throws ValueError on unknown algorithm; translate to
            // a TransferException so callers see the library's exception
            // hierarchy rather than a raw VM error.
            throw new TransferException(\sprintf(
                'Checksum verification: hash algorithm "%s" is not supported by PHP — %s.',
                $algo,
                $e->getMessage(),
            ));
        }
        if ($localHex === false) {
            throw new TransferException(\sprintf(
                'Checksum verification: could not hash local file %s with %s.',
                $localPath,
                $algo,
            ));
        }

        try {
            $remoteHex = $hasher->hash($this, $hashedPath ?? $remotePath);
        } finally {
            // ext-ssh2 takes the limit off a session when the output of a
            // command is read, as ShellSumRemoteHasher does.
            if ($this->sshSession !== null && $this->sessionTimeout !== null) {
                $this->ssh2->setTimeout($this->sshSession, $this->sessionTimeout);
            }
        }
        if (! hash_equals(strtolower($localHex), strtolower($remoteHex))) {
            return new TransferException(\sprintf(
                'Checksum mismatch (%s) for %s: local=%s remote=%s',
                $algo,
                $remotePath,
                $localHex,
                $remoteHex,
            ));
        }
        $this->log('debug', 'Checksum verified', [
            'remote' => $remotePath,
            'algorithm' => $algo,
        ]);

        return null;
    }

    /** {@inheritDoc} */
    public function scpDownload(string $remoteFilePath, ?string $localFileName = null): self
    {
        PathValidator::validateRemotePath($remoteFilePath);

        $this->retry('scpDownload', fn(): true => $this->doScpDownload($remoteFilePath, $localFileName));

        return $this;
    }

    /**
     * SCP-receive body, wrapped by {@see scpDownload()} in the retry loop.
     * SCP transfers are non-atomic — bytes land at `$savePath` directly.
     */
    private function doScpDownload(string $remoteFilePath, ?string $localFileName): true
    {
        $session = $this->requireSession();
        $sftp = $this->requireSftp();

        if ($this->statRemote($remoteFilePath) === false) {
            throw new TransferException('Remote file does not exist or no permissions to read: ' . $remoteFilePath);
        }

        $savePath = $this->prefixedLocal($localFileName ?? pathinfo($remoteFilePath, PATHINFO_BASENAME));

        $this->log('debug', 'SCP download start', [
            'remote' => $remoteFilePath,
            'local' => $savePath,
        ]);
        $started = microtime(true);

        if (! $this->ask($sftp, fn(): bool => $this->ssh2->scpRecv($session, $remoteFilePath, $savePath))) {
            throw new TransferException('Could not SCP-download file: ' . $remoteFilePath);
        }

        $this->log('info', 'SCP download ok', [
            'remote' => $remoteFilePath,
            'local' => $savePath,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
        ]);

        return true;
    }

    /** {@inheritDoc} */
    public function scpUpload(string $localFilePath, ?string $remoteFileName = null): self
    {
        $this->retry('scpUpload', fn(): true => $this->doScpUpload($localFilePath, $remoteFileName));

        return $this;
    }

    /**
     * SCP-send body, wrapped by {@see scpUpload()} in the retry loop.
     * SCP transfers are non-atomic — bytes land at the final path in one
     * pass, with fixed-mode 0o644.
     */
    private function doScpUpload(string $localFilePath, ?string $remoteFileName): true
    {
        $session = $this->requireSession();
        $sftp = $this->requireSftp();

        if (! is_file($localFilePath)) {
            throw new TransferException('Local file does not exist or is not readable: ' . $localFilePath);
        }

        $savePath = PathValidator::joinRemote(
            $this->remotePrefix,
            $remoteFileName ?? pathinfo($localFilePath, PATHINFO_BASENAME),
        );

        $this->log('debug', 'SCP upload start', [
            'local' => $localFilePath,
            'remote' => $savePath,
        ]);
        $started = microtime(true);

        if (! $this->ask($sftp, fn(): bool => $this->ssh2->scpSend($session, $localFilePath, $savePath, 0o644))) {
            throw new TransferException('Could not SCP-upload file: ' . $localFilePath);
        }

        $this->log('info', 'SCP upload ok', [
            'local' => $localFilePath,
            'remote' => $savePath,
            'duration_ms' => (int) ((microtime(true) - $started) * 1000),
        ]);

        return true;
    }

    /** {@inheritDoc} */
    public function remove(string $remoteFilePath): self
    {
        return $this->running(fn(): self => $this->doRemove($remoteFilePath));
    }

    /** The body of {@see remove()}: a stat, then the delete. */
    private function doRemove(string $remoteFilePath): self
    {
        $sftp = $this->requireSftp();
        $fullPath = PathValidator::joinRemote($this->remotePrefix, $remoteFilePath);

        if ($this->ask($sftp, fn(): array|false => $this->ssh2->sftpStat($sftp, $fullPath)) === false) {
            throw new RemoteFilesystemException('Remote file does not exist or no permissions to read: ' . $fullPath);
        }

        if (! $this->ask($sftp, fn(): bool => $this->ssh2->sftpUnlink($sftp, $fullPath))) {
            throw new RemoteFilesystemException('Unable to remove remote file: ' . $fullPath);
        }

        $this->log('debug', 'SFTP remove ok', ['remote' => $fullPath]);

        return $this;
    }

    /** {@inheritDoc} */
    public function rename(string $remoteFilePath, string $newRemoteFilePath): self
    {
        return $this->running(fn(): self => $this->doRename($remoteFilePath, $newRemoteFilePath));
    }

    /** The body of {@see rename()}: a stat, then the rename. */
    private function doRename(string $remoteFilePath, string $newRemoteFilePath): self
    {
        $sftp = $this->requireSftp();
        $from = PathValidator::joinRemote($this->remotePrefix, $remoteFilePath);
        $to = PathValidator::joinRemote($this->remotePrefix, $newRemoteFilePath);

        if ($this->ask($sftp, fn(): array|false => $this->ssh2->sftpStat($sftp, $from)) === false) {
            throw new RemoteFilesystemException('Remote source does not exist or no permissions to read: ' . $from);
        }

        if (! $this->ask($sftp, fn(): bool => $this->ssh2->sftpRename($sftp, $from, $to))) {
            throw new RemoteFilesystemException(\sprintf('Unable to rename %s to %s.', $from, $to));
        }

        $this->log('debug', 'SFTP rename ok', ['from' => $from, 'to' => $to]);

        return $this;
    }

    /** {@inheritDoc} */
    public function getFileList(string $remotePath, bool $includeDotEntries = false): array
    {
        return $this->running(fn(): array => $this->doGetFileList($remotePath, $includeDotEntries));
    }

    /**
     * The body of {@see getFileList()}.
     *
     * @return list<string>
     */
    private function doGetFileList(string $remotePath, bool $includeDotEntries): array
    {
        PathValidator::validateRemotePath($remotePath);

        $sftp = $this->requireSftp();
        $uri = $this->remoteStreamUri($sftp, $remotePath);

        if ($this->ask($sftp, static fn(): array|false => @stat($uri)) === false) {
            $this->assertSessionAlive();

            throw new RemoteFilesystemException('Remote directory does not exist or no permissions to read: ' . $remotePath);
        }

        $handle = $this->ask($sftp, static fn(): mixed => @opendir($uri));
        if ($handle === false) {
            $this->assertSessionAlive();

            throw new RemoteFilesystemException('Unable to open remote directory: ' . $remotePath);
        }

        $files = [];

        try {
            while (($entry = $this->ask($sftp, static fn(): string|false => readdir($handle))) !== false) {
                $this->requireSftp(); // a signal handler can have closed the client
                if (! $includeDotEntries && ($entry === '.' || $entry === '..')) {
                    continue;
                }
                $files[] = $entry;
            }
        } finally {
            closedir($handle);
        }

        // readdir() returns false at the end of the directory and on a dead
        // session alike. A session that still answers after the loop was
        // alive during it, so the list is complete.
        $this->statRemote($remotePath);

        return $files;
    }

    /**
     * {@inheritDoc}
     *
     * @return array<int|string, int>
     */
    public function stat(string $remotePath): array
    {
        PathValidator::validateRemotePath($remotePath);

        $result = $this->running(function () use ($remotePath): array|false {
            $sftp = $this->requireSftp();

            return $this->ask($sftp, fn(): array|false => $this->ssh2->sftpStat($sftp, $remotePath));
        });
        if ($result === false) {
            throw new RemoteFilesystemException('Unable to stat remote path: ' . $remotePath);
        }

        return $result;
    }

    /** {@inheritDoc} */
    public function makeDirectory(string $path, int $mode = 0o755, bool $recursive = false): self
    {
        PathValidator::validateRemotePath($path);

        if (! $this->running(fn(): bool => $this->createRemoteDirectory($path, $mode, $recursive))) {
            throw new RemoteFilesystemException('Unable to create remote directory: ' . $path);
        }

        $this->log('debug', 'SFTP mkdir ok', ['path' => $path, 'mode' => $mode, 'recursive' => $recursive]);

        return $this;
    }

    /** {@inheritDoc} */
    public function removeDirectory(string $path): self
    {
        PathValidator::validateRemotePath($path);

        $removed = $this->running(function () use ($path): bool {
            $sftp = $this->requireSftp();

            return $this->ask($sftp, fn(): bool => $this->ssh2->sftpRmdir($sftp, $path));
        });
        if (! $removed) {
            throw new RemoteFilesystemException('Unable to remove remote directory: ' . $path);
        }

        $this->log('debug', 'SFTP rmdir ok', ['path' => $path]);

        return $this;
    }

    /** {@inheritDoc} */
    public function walk(string $remoteDir, SymlinkPolicy $symlinks = SymlinkPolicy::Skip): iterable
    {
        PathValidator::validateRemotePath($remoteDir);
        $this->requireSftp(); // surface "not connected" before the generator runs

        return $this->walkInternal($remoteDir, $symlinks, []);
    }

    /**
     * {@inheritDoc}
     *
     * Walks the local tree top-down (so dirs land before the files
     * inside them), `mkdir`s each subdir on the remote, and sends each
     * file the way {@see upload()} does — atomic write, retry,
     * file-size verification, and progress emission all apply per file.
     */
    public function uploadDirectory(
        string $localDir,
        string $remoteDir,
        bool $createRemoteDir = true,
        ?ProgressListenerInterface $progress = null,
        ConflictPolicy $onConflict = ConflictPolicy::Overwrite,
        SymlinkPolicy $symlinks = SymlinkPolicy::Skip,
        bool $bestEffort = false,
    ): UploadResult {
        if (! is_dir($localDir)) {
            throw new ConfigurationException(
                'uploadDirectory(): local directory does not exist or is not a directory: ' . $localDir,
            );
        }
        PathValidator::validateRemotePath($remoteDir);
        // Joined before the rtrim, so that $remoteDir === '/' (an absolute
        // bypass of the prefix) still validates: rtrim('/', '/') on its own
        // would leave '', which PathValidator rejects as empty.
        $prefixedRoot = rtrim(PathValidator::joinRemote($this->remotePrefix, $remoteDir), '/');
        $remoteDir = rtrim($remoteDir, '/');

        // Throws at once on a client that never connected.
        $this->requireSftp();
        if ($createRemoteDir) {
            // A refusal is not an error here: each file's upload says whether
            // the directory is there.
            $this->ensureRemoteDirectory($prefixedRoot, true);
        }

        $localRoot = rtrim($localDir, \DIRECTORY_SEPARATOR);

        $files = 0;
        $bytes = 0;
        $skipped = [];
        $failures = [];
        $inside = [];
        // The upload is inside $localDir from the start, so a link back to
        // it is a cycle. stat(), not lstat(): $localDir may be a link itself.
        if ($symlinks === SymlinkPolicy::Follow) {
            $rootStat = @stat($localRoot);
            if ($rootStat !== false) {
                $inside[$rootStat['dev'] . ':' . $rootStat['ino']] = true;
            }
        }

        $this->log('debug', 'SFTP upload directory start', [
            'local' => $localRoot,
            'remote' => $remoteDir,
            'conflict' => $onConflict->name,
            'symlinks' => $symlinks->name,
            'best_effort' => $bestEffort,
        ]);

        $this->uploadDirectoryRecurse(
            $localRoot,
            $remoteDir,
            $progress,
            $onConflict,
            $symlinks,
            $bestEffort,
            $inside,
            $files,
            $bytes,
            $skipped,
            $failures,
        );

        $this->log('info', 'SFTP upload directory ok', [
            'local' => $localRoot,
            'remote' => $remoteDir,
            'files' => $files,
            'bytes' => $bytes,
            'skipped' => \count($skipped),
            'failures' => \count($failures),
        ]);

        return new UploadResult(max(0, $files), max(0, $bytes), $skipped, $failures);
    }

    /**
     * Manual top-down recursion for uploadDirectory. Replaces the
     * RecursiveDirectoryIterator path because the iterator can't
     * cleanly express the (a) conflict-policy probe, (b) symlink-
     * follow with inode cycle detection, and (c) best-effort
     * collection without each branch fighting the iterator's flags.
     *
     * @param array<string, true> $inside under {@see SymlinkPolicy::Follow},
     *        the directories the upload is inside, `$localDir` included,
     *        keyed by 'dev:ino'
     * @param list<string> $skipped
     * @param-out list<string> $skipped
     * @param list<DirectoryFailure> $failures
     * @param-out list<DirectoryFailure> $failures
     */
    private function uploadDirectoryRecurse(
        string $localDir,
        string $remoteDir,
        ?ProgressListenerInterface $progress,
        ConflictPolicy $onConflict,
        SymlinkPolicy $symlinks,
        bool $bestEffort,
        array $inside,
        int &$files,
        int &$bytes,
        array &$skipped,
        array &$failures,
    ): void {
        try {
            $iter = new \DirectoryIterator($localDir);
        } catch (\UnexpectedValueException $e) {
            throw new ConfigurationException(
                'uploadDirectory(): unable to read local directory ' . $localDir . ': ' . $e->getMessage(),
                previous: $e,
            );
        }
        foreach ($iter as $info) {
            if ($info->isDot()) {
                continue;
            }
            $localPath = $info->getPathname();
            $remotePath = $remoteDir . '/' . str_replace(\DIRECTORY_SEPARATOR, '/', $info->getBasename());
            $isLink = $info->isLink();

            // Symlink policy gate — Skip records and bails; Follow lets
            // the regular flow handle the (resolved) entry but only
            // after cycle detection.
            if ($isLink && $symlinks === SymlinkPolicy::Skip) {
                $skipped[] = $localPath;
                $this->log('debug', 'SFTP upload directory skipped symlink', ['local' => $localPath]);

                continue;
            }

            // For follow mode, classify by RESOLVED target (isDir/isFile
            // on a SplFileInfo of a symlink follows the link).
            if ($info->isDir()) {
                // A directory the upload is inside already is a cycle. Real
                // directories are checked too: a link can lead to a parent of
                // $localDir, and $localDir then appears again below it.
                // The entry's own key goes into a copy, for its subtree only.
                $insideEntry = $inside;
                if ($symlinks === SymlinkPolicy::Follow) {
                    $st = @stat($localPath);
                    if ($st !== false) {
                        $key = $st['dev'] . ':' . $st['ino'];
                        if (isset($inside[$key])) {
                            $skipped[] = $localPath . ' (cycle)';
                            $this->log('debug', 'SFTP upload directory skipped cycle', [
                                'local' => $localPath,
                            ]);

                            continue;
                        }
                        $insideEntry[$key] = true;
                    }
                }

                try {
                    // Computed inside the try so that a local name the
                    // path rules reject becomes this entry's own
                    // failure (or a rethrow when !$bestEffort), not an
                    // abort of the whole call. $remotePath itself stays
                    // unprefixed for the recursion; doUpload() applies
                    // the prefix on its own, and joining twice would
                    // double it for a relative prefix.
                    $prefixedPath = PathValidator::joinRemote($this->remotePrefix, $remotePath);
                    if (! $this->ensureRemoteDirectory($prefixedPath, false)) {
                        throw new RemoteFilesystemException(
                            'uploadDirectory(): unable to create remote directory ' . $prefixedPath,
                        );
                    }
                    $this->uploadDirectoryRecurse(
                        $localPath,
                        $remotePath,
                        $progress,
                        $onConflict,
                        $symlinks,
                        $bestEffort,
                        $insideEntry,
                        $files,
                        $bytes,
                        $skipped,
                        $failures,
                    );
                } catch (\Throwable $e) {
                    if (! $bestEffort) {
                        throw $e;
                    }
                    $failures[] = new DirectoryFailure($localPath, $e->getMessage(), $e::class);
                }

                continue;
            }

            // File (or symlink-to-file under Follow): apply conflict
            // policy first, then send it.
            try {
                // See the directory branch above: computed inside the
                // try so that a rejected path becomes this file's own
                // failure, not an abort of the whole call.
                $prefixedPath = PathValidator::joinRemote($this->remotePrefix, $remotePath);
                // statRemote(): a dead session must never read as "no such
                // file", or the upload overwrites what Skip and Fail keep.
                $mayReplace = $onConflict === ConflictPolicy::Overwrite;
                $exists = ! $mayReplace
                    && $this->retry('uploadDirectory', fn(): array|false => $this->statRemote($prefixedPath)) !== false;
                // A file that appears during the upload is the same conflict.
                // The check above stays outside the retry: a second attempt
                // may find what the first one wrote.
                $sent = $exists ? false : $this->retryUpload(
                    'upload',
                    fn(): int|false => $this->doUpload($localPath, $remotePath, $progress, $mayReplace),
                );
                // Not `! $sent`: an empty file sends 0 bytes.
                if ($sent === false) {
                    if ($onConflict === ConflictPolicy::Skip) {
                        $skipped[] = $localPath;
                        $this->log('debug', 'SFTP upload directory skipped existing', [
                            'local' => $localPath,
                            'remote' => $prefixedPath,
                        ]);

                        continue;
                    }

                    // ConflictPolicy::Fail
                    throw new RemoteFilesystemException(
                        'uploadDirectory(): refusing to overwrite existing remote file ' . $prefixedPath
                        . ' (ConflictPolicy::Fail)',
                    );
                }
                $files++;
                // Not the size on disk: the listener may have moved or
                // changed the file.
                $bytes += $sent;
            } catch (\Throwable $e) {
                if (! $bestEffort) {
                    throw $e;
                }
                $failures[] = new DirectoryFailure($localPath, $e->getMessage(), $e::class);
            }
        }
    }

    /**
     * Create the remote directory `$path` unless something is there already.
     * The stat and the mkdir are retried as one step, because the mkdir may
     * have reached the server before the session dropped.
     *
     * @return bool false when a live server refused the mkdir
     * @throws ConnectionException the session is dead, or there is none
     */
    private function ensureRemoteDirectory(string $path, bool $recursive): bool
    {
        return $this->retry('uploadDirectory', function () use ($path, $recursive): bool {
            if ($this->statRemote($path) !== false
                || $this->createRemoteDirectory($path, 0o755, $recursive)) {
                return true;
            }
            $this->assertSessionAlive();

            return false;
        });
    }

    /**
     * {@inheritDoc}
     *
     * Walks the remote tree top-down, `mkdir`s each subdir locally,
     * and delegates per-file transfer to {@see download()}.
     */
    public function downloadDirectory(
        string $remoteDir,
        string $localDir,
        ?ProgressListenerInterface $progress = null,
        ConflictPolicy $onConflict = ConflictPolicy::Overwrite,
        SymlinkPolicy $symlinks = SymlinkPolicy::Skip,
        bool $bestEffort = false,
    ): DownloadResult {
        PathValidator::validateRemotePath($remoteDir);
        $remoteDir = rtrim($remoteDir, '/');

        // An empty $localDir would turn every local path into `/<name>`
        // below, which bypasses the prefix and writes into `/`.
        if ($localDir === '') {
            throw new ConfigurationException('downloadDirectory(): local directory must not be empty');
        }
        // $localDir stays unprefixed for download(), which applies the
        // local prefix itself; the local checks and mkdirs use the
        // prefixed path.
        $localRoot = $this->prefixedLocal($localDir);
        if (! is_dir($localRoot) && ! @mkdir($localRoot, 0o755, true) && ! is_dir($localRoot)) {
            throw new ConfigurationException(
                'downloadDirectory(): local directory could not be created: ' . $localRoot,
            );
        }
        $localDir = rtrim($localDir, '/');

        $filesTransferred = 0;
        $bytesTransferred = 0;
        $skipped = [];
        $failures = [];

        $this->log('debug', 'SFTP download directory start', [
            'remote' => $remoteDir,
            'local' => $localDir,
            'conflict' => $onConflict->name,
            'symlinks' => $symlinks->name,
            'best_effort' => $bestEffort,
        ]);

        $this->downloadDirectoryRecurse(
            $remoteDir,
            $localDir,
            $progress,
            $onConflict,
            $symlinks,
            $bestEffort,
            $filesTransferred,
            $bytesTransferred,
            $skipped,
            $failures,
        );

        $this->log('info', 'SFTP download directory ok', [
            'remote' => $remoteDir,
            'local' => $localDir,
            'files' => $filesTransferred,
            'bytes' => $bytesTransferred,
            'skipped' => \count($skipped),
            'failures' => \count($failures),
        ]);

        // Clamp on the boundary: the helper widens int<0, max> back to
        // plain int through the recursive by-ref parameter, but the
        // counters are only ever incremented so the runtime invariant
        // holds. max(0, ...) re-establishes the type for the value object.
        return new DownloadResult(max(0, $filesTransferred), max(0, $bytesTransferred), $skipped, $failures);
    }

    /**
     * Remove a remote directory and everything beneath it.
     *
     * Recurses post-order: files (and symlinks) are unlinked, empty
     * directories are rmdir'd. The root `$remoteDir` itself is removed
     * last. Server permissions still apply — a write-protected leaf
     * surfaces a {@see RemoteFilesystemException} from the underlying
     * unlink/rmdir, which propagates verbatim so callers can act on it.
     *
     * Never retried: a session that drops ends the call.
     *
     * @throws RemoteFilesystemException
     * @throws ConnectionException the session dropped while an entry was listed or classified, or a
     *     signal handler closed the client, also when it connected again
     */
    public function removeDirectoryTree(string $remoteDir): self
    {
        return $this->running(fn(): self => $this->doRemoveDirectoryTree($remoteDir));
    }

    /** The body of {@see removeDirectoryTree()}, all of it on the session the call began with. */
    private function doRemoveDirectoryTree(string $remoteDir): self
    {
        PathValidator::validateRemotePath($remoteDir);
        // `/` becomes an empty path here, and getFileList() refuses that on
        // purpose: the server's root is never removed.
        $remoteDir = rtrim($remoteDir, '/');
        $sftp = $this->requireSftp();

        $this->log('debug', 'SFTP remove directory tree start', ['remote' => $remoteDir]);
        $this->removeTreeRecurse($sftp, $remoteDir);

        if (! $this->ask($sftp, fn(): bool => $this->ssh2->sftpRmdir($sftp, $remoteDir))) {
            throw new RemoteFilesystemException(
                'removeDirectoryTree(): unable to remove remote directory ' . $remoteDir,
            );
        }
        $this->log('info', 'SFTP remove directory tree ok', ['remote' => $remoteDir]);

        return $this;
    }

    /**
     * Yield recursive entries post-order. Lives outside walk() so the
     * generator semantics don't defer the "no connection" check to the
     * first iteration step.
     *
     * Under {@see SymlinkPolicy::Follow}, `$inside` holds the directories
     * the walk is inside, as the server resolves them, the current one
     * last. A link to one of them is a cycle. Any other link to a directory
     * is entered, also when the walk has been in that directory before.
     *
     * Every read goes through {@see retry()} on its own, so a session
     * that drops between two entries is revived and the walk goes on with
     * the entry it had reached.
     *
     * @param list<string> $inside empty for `$remoteDir` of the walk() call
     *
     * @return \Generator<RemoteEntry>
     */
    private function walkInternal(string $remoteDir, SymlinkPolicy $symlinks, array $inside): \Generator
    {
        // Resolved inside the generator, so that a dropped session is retried.
        if ($inside === [] && $symlinks === SymlinkPolicy::Follow) {
            $root = $this->retry('walk', fn(): ?string => $this->resolveRemote($remoteDir));
            $inside = [$root ?? rtrim($remoteDir, '/')];
        }
        $current = $inside === [] ? '' : $inside[\count($inside) - 1];
        $remoteDir = rtrim($remoteDir, '/');

        foreach ($this->retry('walk', fn(): array => $this->getFileList($remoteDir === '' ? '/' : $remoteDir)) as $name) {
            $path = $remoteDir . '/' . $name;
            $type = $this->retry('walk', fn(): EntryType => $this->entryType($path));

            // Symlink + Follow: resolve via sftpStat (follows the link),
            // re-classify by the target's mode bits, descend through the
            // link path when the target is a directory.
            if ($type === EntryType::Symlink && $symlinks === SymlinkPolicy::Follow) {
                $targetStat = $this->retry('walk', fn(): array|false => $this->statRemote($path));
                if ($targetStat === false || ! isset($targetStat['mode'])) {
                    // Dangling or unreadable target — preserve the symlink
                    // entry so the caller can see what was there.
                    yield new RemoteEntry($path, EntryType::Symlink, null);

                    continue;
                }

                $targetType = match ($targetStat['mode'] & 0o170000) {
                    0o040000 => EntryType::Directory,
                    0o100000 => EntryType::File,
                    default => EntryType::Other,
                };

                if ($targetType === EntryType::Directory) {
                    $target = $this->retry('walk', fn(): ?string => $this->resolveRemote($path));
                    // No link resolves to itself: a server that answers so
                    // does not resolve links, and cycles would go unseen.
                    if ($target === null || $target === $current . '/' . $name) {
                        $this->log('notice', 'SFTP walk could not resolve symlink, not followed', [
                            'remote' => $path,
                        ]);
                        yield new RemoteEntry($path, EntryType::Symlink, null);

                        continue;
                    }
                    if (\in_array($target, $inside, true)) {
                        $this->log('debug', 'SFTP walk skipped symlink cycle', [
                            'remote' => $path,
                        ]);

                        continue;
                    }

                    yield from $this->walkInternal($path, $symlinks, [...$inside, $target]);
                    yield new RemoteEntry($path, EntryType::Directory, null);

                    continue;
                }

                if ($targetType === EntryType::File) {
                    $size = isset($targetStat['size']) ? max(0, $targetStat['size']) : null;
                    yield new RemoteEntry($path, EntryType::File, $size);

                    continue;
                }

                // Socket / FIFO / device behind a symlink — preserve the
                // symlink classification rather than collapsing to Other.
                yield new RemoteEntry($path, EntryType::Symlink, null);

                continue;
            }

            // Default path: directory recursion, symlink-as-symlink under
            // Skip mode, files yielded with size, everything else yielded
            // with no size.
            if ($type === EntryType::Directory) {
                yield from $this->walkInternal($path, $symlinks, [...$inside, $current . '/' . $name]);
                yield new RemoteEntry($path, EntryType::Directory, null);

                continue;
            }
            $size = null;
            if ($type === EntryType::File) {
                $size = $this->retry('walk', fn(): ?int => $this->statSize($path));
            }
            yield new RemoteEntry($path, $type, $size);
        }
    }

    /**
     * Post-order recursive cleanup body shared by removeDirectoryTree().
     * Walks each entry, unlinks files + symlinks, rmdir's empty
     * subdirectories. Does NOT remove `$remoteDir` itself — caller does
     * that as the last step so the root error message is unambiguous.
     *
     * @param resource $sftp the session the call began with; every delete goes over it
     *
     * @throws ConnectionException the client is on another session by now, or on none
     */
    private function removeTreeRecurse(mixed $sftp, string $remoteDir): void
    {
        foreach ($this->getFileList($remoteDir) as $name) {
            $path = $remoteDir . '/' . $name;
            $type = $this->entryType($path);
            // The listing and the type come from the session the client has
            // now. A signal handler can have connected it to another server
            // meanwhile, and what is there says nothing about this tree.
            if ($this->requireSftp() !== $sftp) {
                throw new ConnectionException(
                    'removeDirectoryTree(): the client connected again meanwhile; the rest of the tree is still there.',
                );
            }
            if ($type === EntryType::Directory) {
                $this->removeTreeRecurse($sftp, $path);
                if (! $this->ask($sftp, fn(): bool => $this->ssh2->sftpRmdir($sftp, $path))) {
                    throw new RemoteFilesystemException(
                        'removeDirectoryTree(): unable to remove remote directory ' . $path,
                    );
                }

                continue;
            }
            // Files, symlinks, other — all go through sftpUnlink.
            if (! $this->ask($sftp, fn(): bool => $this->ssh2->sftpUnlink($sftp, $path))) {
                throw new RemoteFilesystemException(
                    'removeDirectoryTree(): unable to remove remote entry ' . $path,
                );
            }
        }
    }

    /**
     * Recursive worker for downloadDirectory(). Pre-order: create local
     * subdir, then download files within, then recurse into nested dirs.
     *
     * The listing and each classification go through {@see retry()};
     * the files bring their own retry with {@see download()}.
     *
     * @param list<string> $skipped
     * @param-out list<string> $skipped
     * @param list<DirectoryFailure> $failures
     * @param-out list<DirectoryFailure> $failures
     */
    private function downloadDirectoryRecurse(
        string $remoteDir,
        string $localDir,
        ?ProgressListenerInterface $progress,
        ConflictPolicy $onConflict,
        SymlinkPolicy $symlinks,
        bool $bestEffort,
        int &$filesTransferred,
        int &$bytesTransferred,
        array &$skipped,
        array &$failures,
    ): void {
        $names = $this->retry('downloadDirectory', fn(): array => $this->getFileList($remoteDir === '' ? '/' : $remoteDir));
        foreach ($names as $name) {
            $remotePath = $remoteDir . '/' . $name;
            // $localPath is handed to download() as is (it applies the
            // local prefix); $localTarget is where the entry really lands.
            $localPath = $localDir . '/' . $name;
            $localTarget = $this->prefixedLocal($localPath);

            try {
                $type = $this->retry('downloadDirectory', fn(): EntryType => $this->entryType($remotePath));
            } catch (\Throwable $e) {
                if (! $bestEffort) {
                    throw $e;
                }
                $failures[] = new DirectoryFailure($remotePath, $e->getMessage(), $e::class);

                continue;
            }

            // Symlink / device / FIFO entries: skip by default; under
            // Follow we'd need lstat-then-stat dance — for the first
            // cut, document Follow as "no-op on remote side" because
            // libssh2's per-link target resolution isn't exposed by
            // ext-ssh2's url_stat consistently across versions.
            if ($type === EntryType::Symlink || $type === EntryType::Other) {
                $skipped[] = $remotePath;
                if ($type === EntryType::Symlink && $symlinks === SymlinkPolicy::Follow) {
                    // Record the gap loudly so the caller knows why their
                    // symlink got skipped despite Follow being requested.
                    $this->log('notice', 'SFTP download directory cannot follow remote symlink', [
                        'remote' => $remotePath,
                        'reason' => 'remote-side symlink-follow deferred — see CHANGELOG',
                    ]);
                }

                continue;
            }
            if ($type === EntryType::Directory) {
                try {
                    if (! is_dir($localTarget) && ! @mkdir($localTarget, 0o755, true) && ! is_dir($localTarget)) {
                        throw new RemoteFilesystemException(
                            'downloadDirectory(): unable to create local directory ' . $localTarget,
                        );
                    }
                    $this->downloadDirectoryRecurse(
                        $remotePath,
                        $localPath,
                        $progress,
                        $onConflict,
                        $symlinks,
                        $bestEffort,
                        $filesTransferred,
                        $bytesTransferred,
                        $skipped,
                        $failures,
                    );
                } catch (\Throwable $e) {
                    if (! $bestEffort) {
                        throw $e;
                    }
                    $failures[] = new DirectoryFailure($remotePath, $e->getMessage(), $e::class);
                }

                continue;
            }

            // EntryType::File
            try {
                if ($onConflict !== ConflictPolicy::Overwrite && is_file($localTarget)) {
                    if ($onConflict === ConflictPolicy::Skip) {
                        $skipped[] = $remotePath;

                        continue;
                    }

                    // ConflictPolicy::Fail — local file is the caller's
                    // problem, not the server's, hence ConfigurationException
                    // rather than RemoteFilesystemException.
                    throw new ConfigurationException(
                        'downloadDirectory(): refusing to overwrite existing local file ' . $localTarget
                        . ' (ConflictPolicy::Fail)',
                    );
                }
                $this->download($remotePath, $localPath, $progress);
                $filesTransferred++;
                // The local size, not another remote stat: a session that
                // drops here must not turn a file that arrived into a
                // failure. `@`: a listener may have moved the file away in
                // completed(), and filesize() warns on a missing file.
                clearstatcache(true, $localTarget);
                $bytesTransferred += (int) @filesize($localTarget);
            } catch (\Throwable $e) {
                if (! $bestEffort) {
                    throw $e;
                }
                $failures[] = new DirectoryFailure($remotePath, $e->getMessage(), $e::class);
            }
        }
    }

    /**
     * Classify a remote path using lstat() via the SFTP stream wrapper.
     *
     * Returns:
     *  - Directory for `S_IFDIR` entries
     *  - Symlink for `S_IFLNK` (lstat preserves the link mode bits)
     *  - File for `S_IFREG`
     *  - Other for sockets / FIFOs / devices, or when a live server cannot
     *    stat the entry
     *
     * Falls back to a follow-symlink sftpStat if lstat returns false — some
     * libssh2 stream wrappers (older builds) don't expose the link variant.
     *
     * @throws ConnectionException both stats failed because the session is dead
     */
    private function entryType(string $remotePath): EntryType
    {
        $sftp = $this->requireSftp();
        $uri = $this->remoteStreamUri($sftp, $remotePath);
        clearstatcache(true, $uri);
        $stat = $this->ask($sftp, static fn(): array|false => @lstat($uri));
        if ($stat === false) {
            // lstat unsupported or path gone — fall back to the SFTP stat
            // which always follows symlinks. We'll mis-classify a symlink
            // to a dir as Directory in that case, which is acceptable
            // degradation for ancient libssh2 builds.
            $sftpStat = $this->statRemote($remotePath);
            if ($sftpStat === false || ! isset($sftpStat['mode'])) {
                return EntryType::Other;
            }
            $mode = $sftpStat['mode'];
        } else {
            $mode = $stat['mode'];
        }

        return match ($mode & 0o170000) {
            0o040000 => EntryType::Directory,
            0o120000 => EntryType::Symlink,
            0o100000 => EntryType::File,
            default => EntryType::Other,
        };
    }

    /** {@inheritDoc} */
    public function fileExists(string $path): bool
    {
        return $this->running(fn(): bool => $this->doFileExists($path));
    }

    /** The body of {@see fileExists()}: a relative path can take a REALPATH before the stat. */
    private function doFileExists(string $path): bool
    {
        PathValidator::validateRemotePath($path);

        $sftp = $this->requireSftp();

        try {
            $uri = $this->remoteStreamUri($sftp, $path);
        } catch (ConnectionException) {
            // The login directory could not be resolved for a relative
            // path; this method reports that as "not there".
            return false;
        }
        clearstatcache(true, $uri);

        return $this->ask($sftp, static fn(): bool => @file_exists($uri));
    }

    /** {@inheritDoc} */
    public function ping(): bool
    {
        return $this->running(function (): bool {
            $sftp = $this->sftp;
            if ($sftp === null) {
                return false;
            }

            // Cheap liveness probe: stat the SFTP root. The adapter already
            // @-suppresses warnings, so a torn-down peer returns false rather
            // than throwing — matches the contract that ping() NEVER raises.
            return $this->ask($sftp, fn(): array|false => $this->ssh2->sftpStat($sftp, '/')) !== false;
        });
    }

    /**
     * @phpstan-assert !null $this->sshSession
     * @return resource
     */
    private function requireSession(): mixed
    {
        // One read: a signal handler can call close() between two.
        $sshSession = $this->sshSession;
        if ($sshSession === null) {
            throw new ConnectionException('SSH session is not established. Call connect() first.');
        }

        return $sshSession;
    }

    /**
     * @phpstan-assert !null $this->sftp
     * @phpstan-assert !null $this->sshSession
     * @return resource
     */
    private function requireSftp(): mixed
    {
        // One read, as in requireSession().
        $sftp = $this->sftp;
        if ($sftp === null) {
            throw new ConnectionException('SFTP subsystem is not initialised. Call connect() first.');
        }

        return $sftp;
    }

    /**
     * Sends one request over `$sftp` and returns its answer: false when it
     * was refused, and as on a dropped session when no answer came within
     * the limit of {@see setRequestTimeout()}. After that every request over
     * `$sftp` is false without being sent.
     *
     * @template T
     * @param resource $sftp
     * @param \Closure(): T $request exactly one request: two would share the time
     * @return T|false
     */
    private function ask(mixed $sftp, \Closure $request): mixed
    {
        if (\in_array($sftp, $this->silentSftps, true)) {
            return false;
        }
        $limit = $this->sessionTimeout;
        $started = hrtime(true);
        $answer = $request();
        if ($answer === false && self::tookTheLimit($started, $limit)) {
            $this->giveUp($sftp);
        }

        return $answer;
    }

    /**
     * ext-ssh2 returns false for "no" and for "no answer" alike. libssh2
     * gives a request up only after the whole limit, so the time tells them
     * apart. A refusal that took as long reads as no answer.
     *
     * @param int $started `hrtime()` right before the request
     */
    private static function tookTheLimit(int $started, ?int $limit): bool
    {
        return $limit !== null && hrtime(true) - $started >= $limit * 1_000_000_000;
    }

    /** @param resource $sftp */
    private function giveUp(mixed $sftp): void
    {
        $this->silentSftps[] = $sftp;
        $this->log('warning', 'SSH session gave no answer in time, it is not used any more');
    }

    /**
     * {@see StreamCopier::copy()} between a local stream and one over
     * `$sftp`, where each chunk counts as one request of {@see ask()}.
     *
     * The limit is for the server only: an upload's writes and a download's
     * reads. A local stream that stalls and then fails says nothing about
     * the session.
     *
     * @param resource $sftp
     * @param resource $from
     * @param resource $to
     * @param bool $upload whether `$to` is the stream over `$sftp`, else `$from`
     * @return int<0, max>
     *
     * @throws ConnectionException the client was closed, or `$sftp` got no answer before
     */
    private function copy(
        mixed $sftp,
        mixed $from,
        mixed $to,
        ?ProgressListenerInterface $progress,
        string $failureMessage,
        bool $upload,
    ): int {
        $limit = $this->sessionTimeout;
        $started = hrtime(true);
        $asking = false; // whether the copy waits for the server now, or for the local stream
        $beforeRead = function () use ($sftp, $upload, &$asking, &$started): void {
            $this->requireSftp(); // the listener can have closed the client
            if (\in_array($sftp, $this->silentSftps, true)) {
                throw new ConnectionException('The SSH session dropped: the server did not answer in time.');
            }
            $asking = ! $upload;
            $started = hrtime(true);
        };
        $beforeWrite = static function () use ($upload, &$asking, &$started): void {
            $asking = $upload;
            $started = hrtime(true);
        };

        try {
            return StreamCopier::copy(
                $from,
                $to,
                $this->chunkSize,
                $progress,
                $failureMessage,
                $beforeRead,
                $beforeWrite,
            );
        } catch (TransferException $e) {
            if ($asking && self::tookTheLimit($started, $limit)) {
                $this->giveUp($sftp);
            }

            throw $e;
        }
    }

    /**
     * Creates `$path`, and with `$recursive` the directories above it.
     *
     * For a recursive call ext-ssh2 sends one request for each level and
     * returns the last answer only. Under a limit each level is asked for
     * here: the late answer to one would be taken for the answer to the next.
     *
     * @return bool false when the server refused `$path`, or did not answer
     */
    private function createRemoteDirectory(string $path, int $mode, bool $recursive): bool
    {
        $sftp = $this->requireSftp();
        if ($recursive && $this->sessionTimeout !== null) {
            $recursive = false;
            $last = \strlen($path) - 1;
            for ($end = strpos($path, '/', 1); $end !== false && $end < $last; $end = strpos($path, '/', $end + 1)) {
                // Refused for each one that is there already, so the answer says nothing.
                $this->ask($sftp, fn(): bool => $this->ssh2->sftpMkdir($sftp, substr($path, 0, $end), $mode, false));
            }
        }

        return $this->ask($sftp, fn(): bool => $this->ssh2->sftpMkdir($sftp, $path, $mode, $recursive));
    }

    /**
     * Whether the server still answers over `$sftp`.
     *
     * Asks for the login directory, which every session has. Not
     * {@see ping()}: it stats `/`, which a healthy server may deny.
     *
     * @param resource $sftp
     */
    private function answers(mixed $sftp): bool
    {
        return $this->ask($sftp, fn(): string|false => $this->ssh2->sftpRealpath($sftp, '.')) !== false;
    }

    /**
     * Tells a dead session from a server that answered "no" after a remote
     * call failed: ext-ssh2 returns the same false for both.
     *
     * @throws ConnectionException the session is dead, or there is none
     */
    private function assertSessionAlive(): void
    {
        if (! $this->answers($this->requireSftp())) {
            throw new ConnectionException('The SSH session dropped: the server no longer answers SFTP requests.');
        }
    }

    /**
     * Stat a remote path (following symlinks) on the current session.
     * false is always the server's answer, never a dead session.
     *
     * @return array<int|string, int>|false
     * @throws ConnectionException the session is dead, or there is none
     */
    private function statRemote(string $remotePath): array|false
    {
        $sftp = $this->requireSftp();
        $stat = $this->ask($sftp, fn(): array|false => $this->ssh2->sftpStat($sftp, $remotePath));
        if ($stat === false) {
            $this->assertSessionAlive();
        }

        return $stat;
    }

    /**
     * The path the server resolves `$remotePath` to (SFTP REALPATH), without
     * a trailing slash, so `''` for `/`. null when a live server gives none.
     *
     * @throws ConnectionException the session is dead, or there is none
     */
    private function resolveRemote(string $remotePath): ?string
    {
        $sftp = $this->requireSftp();
        $resolved = $this->ask($sftp, fn(): string|false => $this->ssh2->sftpRealpath($sftp, $remotePath));
        // ext-ssh2 1.4.1 can answer '' rather than false to a refused request.
        if ($resolved === false || ! str_starts_with($resolved, '/')) {
            $this->assertSessionAlive();

            return null;
        }

        return rtrim($resolved, '/');
    }

    /**
     * Stream-wrapper URI for a remote path. The `ssh2.sftp://` wrapper
     * always sends an absolute path, while the direct SFTP calls (stat,
     * rename, unlink, mkdir, rmdir) let the server resolve a relative one
     * against the login directory. A relative `$path` is therefore joined
     * to the login directory first, so both kinds of call reach the same
     * file. An absolute `$path` is used as given.
     *
     * @param resource $sftp
     * @throws ConnectionException the server did not report an absolute login directory
     */
    private function remoteStreamUri(mixed $sftp, string $path): string
    {
        if (str_starts_with($path, '/')) {
            return $this->ssh2->sftpStreamUri($sftp, $path);
        }

        $loginDirectory = $this->loginDirectory;
        if ($loginDirectory === null) {
            $resolved = $this->ask($sftp, fn(): string|false => $this->ssh2->sftpRealpath($sftp, '.'));
            if ($resolved === false || ! str_starts_with($resolved, '/')) {
                $this->log('error', 'SFTP login directory could not be resolved', ['remote' => $path]);

                throw new ConnectionException(
                    'Could not resolve the SFTP login directory for the relative remote path: ' . $path,
                );
            }
            $loginDirectory = $resolved;
            // A signal handler can have connected to another server meanwhile.
            if ($this->sftp === $sftp) {
                $this->loginDirectory = $loginDirectory;
            }
            $this->log('debug', 'SFTP login directory resolved', ['login_directory' => $resolved]);
        }

        return $this->ssh2->sftpStreamUri($sftp, rtrim($loginDirectory, '/') . '/' . $path);
    }

    /**
     * Runs an operation in the retry loop of {@see runAttempts()}, which
     * explains the parameters, as a {@see running()} call.
     *
     * @template T
     * @param \Closure(): T $operation
     * @param (\Closure(): bool)|null $mayRetry
     * @return T
     */
    private function retry(
        string $opName,
        \Closure $operation,
        ?\Closure $mayRetry = null,
        bool $connect = false,
    ): mixed {
        return $this->running(fn(): mixed => $this->runAttempts($opName, $operation, $mayRetry, $connect));
    }

    /**
     * Runs `$call` so that a {@see close()} meanwhile, from a progress
     * listener or a signal handler, does not end the session under it. The
     * outermost call ends the sessions that were closed: every stream and
     * directory `$call` opened is closed by then, and its last request is over.
     *
     * Every request of a public method runs in here, through {@see retry()}
     * or, when the call is never retried, directly.
     *
     * @template T
     * @param \Closure(): T $call
     * @return T
     */
    private function running(\Closure $call): mixed
    {
        ++$this->callsRunning;

        try {
            return $call();
        } finally {
            if (--$this->callsRunning === 0) {
                $this->endClosedSessions();
            }
        }
    }

    /**
     * Wrap an operation in the configured retry policy + lazy reconnect.
     *
     * The "is this retryable?" decision is delegated to
     * {@see RetryClassifier::isRetryable()} — kept stateless and reusable.
     * The loop itself stays here because lazy reconnect needs the live
     * session state (`$this->sshSession`, `$this->sftp`,
     * `$this->doConnect()`) that a pure-static collaborator can't carry.
     *
     * An attempt opens a session first when one is due, then runs
     * $operation. A session is due at the first attempt of `connect()`, and
     * after an attempt that left the session dead. It stays due until
     * doConnect() has opened it, so a failed reconnect is a failed attempt
     * like any other, or until {@see close()} was called: $operation then
     * runs on what the client has. That is no session, which ends the call,
     * or the one of a connect() that came after the close().
     *
     * Decision flow after a failed attempt:
     * - If the exception is classified as never-retry (auth, config, path
     *   validation, refused host key), propagate immediately.
     * - If there is no session and none is due, propagate as well: the
     *   client never connected, was closed, or an earlier call ended on a
     *   failed reconnect. Waiting cannot help. This looks at the session
     *   now and not at the start of the loop, because a remote hasher or a
     *   progress listener can use the client, and lose its session, inside
     *   $operation.
     * - Otherwise ask the policy for the next delay. 0 means "give up";
     *   propagate the most recent exception.
     * - Then ask $mayRetry, when given. false means the operation cannot
     *   run again (the caller's stream moved and cannot seek back);
     *   propagate the most recent exception, as when the policy gives up.
     * - If ping() reports the session dead, drop it: a new one is due.
     * - Sleep, unless close() was called, then make the next attempt.
     *
     * A call that ends on a failed reconnect leaves the client without a
     * session until `connect()` is called.
     *
     * @template T
     * @param \Closure(): T $operation
     * @param (\Closure(): bool)|null $mayRetry asked before each retry the policy allows;
     *        false rethrows the attempt's exception
     * @param bool $connect whether a session has to be opened before the next attempt
     * @return T
     */
    private function runAttempts(
        string $opName,
        \Closure $operation,
        ?\Closure $mayRetry,
        bool $connect,
    ): mixed {
        $attempt = 0;
        $closes = $this->closes;
        while (true) {
            try {
                if ($connect && $closes === $this->closes) {
                    $this->doConnect($closes);
                }
                // Only now: a connect that threw is still due.
                $connect = false;

                return $operation();
            } catch (SshException $e) {
                if (! RetryClassifier::isRetryable($e)) {
                    throw $e;
                }
                $connect = $connect && $closes === $this->closes;
                $closes = $this->closes;
                $session = $this->sshSession;
                if ($session === null && ! $connect) {
                    throw $e;
                }
                $attempt++;
                $delayMs = $this->retryPolicy->nextDelayMs($attempt, $e);
                if ($delayMs === 0) {
                    throw $e;
                }
                if ($mayRetry !== null && ! $mayRetry()) {
                    throw $e;
                }

                $this->log('warning', $opName . ' failed, retrying', [
                    'op' => $opName,
                    'attempt' => $attempt,
                    'delay_ms' => $delayMs,
                    'exception' => $e::class,
                    'reason' => $e->getMessage(),
                ]);

                // Lazy reconnect: the next attempt opens the new session, after
                // the delay. A server that is away needs that time to come back.
                // Not a session that a signal handler has opened meanwhile.
                if (! $connect && ! $this->ping() && $session === $this->sshSession) {
                    // No call between the comparison and these: PHP can run a
                    // signal handler at one, and its session would be lost.
                    $dropped = $this->sftp;
                    $this->sftp = null;
                    $this->sshSession = null;
                    // Only the dropped one: an older call can still hold another.
                    foreach ($this->silentSftps as $key => $silent) {
                        if ($silent === $dropped) {
                            unset($this->silentSftps[$key]);
                        }
                    }
                    $connect = true;
                    $this->log('warning', 'session looks dead, reconnecting');
                }

                // $delayMs is > 0 here (the === 0 branch above returned).
                if ($closes === $this->closes) {
                    usleep($delayMs * 1000);
                }
            }
        }
    }

    /**
     * Wraps {@see AuthDispatcher::dispatch()} with rate-limiter calls,
     * logging, and the typed `AuthenticationException` on rejection.
     * The dispatcher owns the ssh2_auth_* call selection; this method
     * owns the side effects.
     *
     * A login that the server did not answer within `$requestTimeout` is an
     * `AuthenticationException` too: the server can still count it as a
     * failed one, so it must not be repeated.
     *
     * @param resource $session
     */
    private function authorize(mixed $session, CredentialsInterface $credentials, ?int $requestTimeout): void
    {
        $username = $credentials->getUsername();
        $mode = $credentials->getMode();
        $host = $this->host ?? '';
        $port = $this->port ?? 0;

        // Sleep before the auth call when the limiter says so — guards
        // against accidental account lockout when the CALLER retries.
        $this->authRateLimiter?->beforeAuth($host, $port, $username);

        $started = hrtime(true);
        $ok = AuthDispatcher::dispatch($session, $credentials, $this->ssh2);
        $unanswered = self::tookTheLimit($started, $requestTimeout);
        if ($ok && $unanswered) {
            // ext-ssh2 also says yes when the first request of a login with
            // a password got no answer. Such a session gets no subsystem.
            $ok = $this->ssh2->sftp($session) !== false;
        }

        if (! $ok) {
            $this->authRateLimiter?->recordFailure($host, $port, $username);
            if ($unanswered) {
                $this->log('error', 'SSH authentication got no answer', [
                    'user' => $username,
                    'mode' => $mode->name,
                ]);

                throw new AuthenticationException(\sprintf(
                    'SSH authentication for user "%s" using %s mode got no answer within %d s.',
                    $username,
                    $mode->name,
                    $requestTimeout,
                ));
            }
            $this->log('notice', 'SSH authentication rejected', [
                'user' => $username,
                'mode' => $mode->name,
            ]);

            throw new AuthenticationException(
                'SSH authentication failed for user "' . $username . '" using ' . $mode->name . ' mode.',
            );
        }

        $this->authRateLimiter?->recordSuccess($host, $port, $username);
        $this->log('info', 'SSH authentication ok', [
            'user' => $username,
            'mode' => $mode->name,
        ]);
    }

    /**
     * @return int<0, max>|null null when the server has no size for the path
     * @throws ConnectionException the session is dead, or there is none
     */
    private function statSize(string $remotePath): ?int
    {
        $stat = $this->statRemote($remotePath);
        if ($stat === false || ! isset($stat['size'])) {
            return null;
        }

        // SFTP / POSIX file sizes are always non-negative, but the stub-derived
        // type for ssh2_sftp_stat is plain int. Clamp so PHPStan can prove the
        // non-negative invariant for downstream callers (progress listener
        // expects int<0, max>).
        return max(0, $stat['size']);
    }

    /**
     * Single funnel for every log emission in this class. Auto-merges the
     * connection-scoped base context (correlation_id + host + port once set)
     * with the caller-supplied static context and the per-call extras.
     *
     * Keep secrets OUT of the $context argument: a unit test
     * (LoggerRedactionTest) lints this file for the literal tokens
     * "password" / "passphrase" inside log calls and fails the build if any
     * appear.
     *
     * @param array<string, mixed> $context per-call extras
     */
    private function log(string $level, string $message, array $context = []): void
    {
        $base = [];
        if ($this->correlationId !== null) {
            $base['correlation_id'] = $this->correlationId;
        }
        if ($this->host !== null) {
            $base['host'] = $this->host;
        }
        if ($this->port !== null) {
            $base['port'] = $this->port;
        }

        $this->logger?->log($level, $message, array_merge($base, $this->logContext, $context));
    }

    /**
     * Thin wrapper around {@see HostKeyVerifier::verify()}. The verifier
     * decides Trusted / TofuAppended / throws; the client owns logging
     * and session cleanup.
     *
     * @param resource $session
     */
    private function verifyAgainstKnownHosts(
        mixed $session,
        string $host,
        int $port,
        string $file,
        UnknownHostPolicy $onUnknownHost,
    ): void {
        try {
            $result = HostKeyVerifier::verify(
                $session,
                $host,
                $port,
                $file,
                $onUnknownHost,
                $this->ssh2,
            );
        } catch (ConnectionException $e) {
            $this->ssh2->disconnect($session);
            $msg = $e->getMessage();
            // Map the verifier's specific failure phrasings back to the
            // log levels the operations matrix prescribes (`notice` for
            // policy-rejected unknown hosts, `error` for everything else).
            if (str_starts_with($msg, 'Unknown host')) {
                $this->log('notice', 'Known-hosts: unknown host rejected', [
                    'file' => $file,
                ]);
            } elseif (str_starts_with($msg, 'Known-hosts mismatch')) {
                $this->log('error', 'Known-hosts: host key mismatch (possible MITM)', [
                    'file' => $file,
                ]);
            } else {
                $this->log('error', 'Known-hosts: host key fingerprint unreadable');
            }

            throw $e;
        }

        if ($result->tofuAppended) {
            $this->log('info', 'Known-hosts: TOFU entry appended', [
                'file' => $file,
                'fingerprint' => $result->fingerprint,
            ]);

            return;
        }

        $this->log('debug', 'Known-hosts: host key trusted', ['file' => $file]);
    }

}

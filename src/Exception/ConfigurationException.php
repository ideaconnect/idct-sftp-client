<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Exception;

/**
 * Invalid caller-provided configuration: missing credentials, bad
 * authentication mode, key file that doesn't exist, malformed path, etc.
 * Caught before any network I/O happens, except for what a directory transfer
 * meets on its way.
 */
class ConfigurationException extends SshException {}

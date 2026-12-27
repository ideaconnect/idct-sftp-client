<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Exception;

/**
 * Transport-level failure: TCP refused, SSH handshake failure, unreadable
 * host key, SFTP subsystem unavailable, or attempt to use a method before
 * connect() was called.
 *
 * A host key that was read and refused has a subclass of its own,
 * {@see HostKeyVerificationException}.
 */
class ConnectionException extends SshException {}

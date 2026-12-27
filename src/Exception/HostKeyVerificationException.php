<?php

declare(strict_types=1);

namespace IDCT\Networking\Ssh\Exception;

/**
 * The server's host key was read and refused: it is not the one pinned
 * with `expectedFingerprint`, it does not match the host's entries in the
 * `known_hosts` file, or the file has no entry for the host and
 * {@see \IDCT\Networking\Ssh\KnownHosts\UnknownHostPolicy::Reject} applies.
 *
 * Never retried. The server may not be the one you meant to reach, so
 * alert on it instead of connecting again.
 *
 * Extends {@see ConnectionException}, so `catch (ConnectionException $e)`
 * picks it up too: to tell the two apart, catch this class first. A host
 * key that could not be read at all is a plain ConnectionException.
 */
final class HostKeyVerificationException extends ConnectionException {}

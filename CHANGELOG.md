# Changelog

## Unreleased

### Bug fixes

* Relative remote paths now resolve against the login directory (the
  directory the server starts the SFTP session in) in every method. The
  stream-based calls (`upload()`, `uploadStream()`, `resumeUpload()`,
  `download()`, `downloadStream()`, `resumeDownload()`, `getFileList()`,
  `fileExists()`, `walk()` and the directory helpers) looked a relative
  path up under `/`, while `stat()`, `remove()`, `rename()` and
  `makeDirectory()` already let the server resolve it against the login
  directory (#35).
  - Who sees a change: users of a server whose login directory is not
    `/`, such as a stock OpenSSH server (the user's home directory) or a
    chroot with a home directory inside it. Uploads with a relative
    name (`upload($local)` without a remote name, a relative prefix such
    as `incoming/`) failed there or wrote into `/` while their size
    check, atomic rename and `stat()` looked elsewhere; they now land in
    the login directory. `fileExists()`, `getFileList()` and `walk()`
    with a relative path no longer look under `/`.
  - Servers whose login directory is `/` (e.g. a chroot without a home
    directory inside it) and absolute paths see no change.
  - The cost is one extra SFTP request (`REALPATH .`) per session, at
    the first relative path. A server that does not answer it with an
    absolute path fails that call with `ConnectionException`;
    `fileExists()` returns `false` instead.
  - `Ssh2FunctionsInterface` (internal, see
    [COMPATIBILITY.md](COMPATIBILITY.md)) has a new method,
    `sftpRealpath()`: a custom implementation of that test seam needs it.

* `uploadDirectory()` now creates its directories, and runs its
  `onConflict` check, under the remote prefix — the same place its files
  already went (#36). It previously stated and created `$remoteDir` and
  each subdirectory with the raw, unprefixed path, then handed each file
  to `upload()`, which added the prefix: every file under a relative,
  prefixed `$remoteDir` failed to open (its parent directory existed
  only outside the prefix), and `onConflict: Skip` / `Fail` looked at a
  file outside the prefix instead of the one about to be written.
  - Who sees a change: callers of `uploadDirectory()` with
    `setRemotePrefix()` set and a relative `$remoteDir` see their
    directories, conflict check and files land together. An absolute
    `$remoteDir` still bypasses the prefix.
  - Every caller, with or without a prefix and whatever `$remoteDir`
    is: a local subdirectory whose name the path rules reject (a CR, an
    LF, another control character, ...) is no longer created on the
    server under that name. With `bestEffort` it is one failure for that
    directory, where each file inside it used to fail on its own.
    Without `bestEffort` the call throws `InvalidPathException` before
    its `sftpMkdir()`; for such a directory with no file anywhere under
    it, the call used to create it and return normally.
  - `setRemotePrefix()`'s docblock and the README now name the six
    methods (plus `uploadDirectory()`) the prefix reaches; it never
    applied to the other twelve.

* Atomic uploads replace an existing file on servers that refuse to
  rename onto one (#34). A stock OpenSSH server refuses a plain SFTP
  rename onto an existing file, and ext-ssh2 cannot send the
  `posix-rename@openssh.com` request that would replace it, so with the
  default settings every upload to a path that already held a file
  failed with `TransferException` (`rename of partial ... failed`).
  When that rename fails now and the destination is a regular file, the
  client moves it to a hidden `.{basename}.backup-{hex}` sibling, renames
  the partial into place and deletes the backup. If the second rename
  fails, the old file is moved back; if that fails too, the exception
  message names the backup's path. A directory at the destination is
  never moved.
  - Who sees a change: anyone who replaces files on an OpenSSH-based
    server (both of this repository's test fixtures are) with the
    defaults: `upload()`, `uploadStream()` and `resumeUpload()` onto an
    existing file, and `uploadDirectory()` with its default
    `ConflictPolicy::Overwrite`, which stopped at the first existing
    file. They now replace it in one attempt.
  - A refused rename is no longer retried. Its message held the
    retryable `Failed to copy` fragment, so the default retry policy
    sent the file six times (`upload()`, `uploadDirectory()`) or retried
    five times with nothing left to send (`uploadStream()`,
    `resumeUpload()`) before it gave up. The new messages hold none of
    `RetryClassifier`'s fragments, so the call fails at once; the
    fragment list itself is unchanged. `resumeUpload()` still keeps its
    `.resume` partial after a failure, and a later call only repeats the
    rename. A session that drops at the first rename is not a refusal: it is
    still retried (#55).
  - A session that drops at a later rename is a `TransferException` and
    is not retried (#106). The server may have made that rename or not,
    so the message names both places: if the backup exists it is the old
    file, and a file at the destination is the new one; otherwise the
    old file is at the destination. No later call deletes a backup that
    was left.
  - The extra requests (a stat, two renames, an unlink) happen only when
    the first rename fails: a new destination costs nothing extra. The
    destination is missing for the moment between the two renames but
    never half-written. A backup that cannot be deleted is logged as a
    warning (`SFTP backup cleanup failed`) and the upload still
    succeeds; `reason` says whether the server refused or the session
    dropped.
  - The `getMessage()` text of a rename failure changed (it starts with
    `Could not move the upload into place at ...`); message text is not
    part of the covered surface (see [COMPATIBILITY.md](COMPATIBILITY.md)).
  - `uploadDirectory()` with `ConflictPolicy::Skip` or `Fail` does not
    replace a file this way (#64). When another client creates the file
    while ours is being sent, the server refuses the rename and the file
    is kept: `Skip` records it in `skipped`, and `Fail` reports the same
    `RemoteFilesystemException` as for a file that was there before. 1.0.2
    kept the file too, but both policies sent ours six times with the
    default retry policy and then failed with `TransferException`.

* Host-key pinning with `connect()`'s `expectedFingerprint` works with
  the documented defaults (#33). `connect()` passed
  `FingerprintAlgorithm->value | FingerprintEncoding->value` to
  `ssh2_fingerprint()`, and the default `Sha256` (`2`) is ext-ssh2's
  `SSH2_FINGERPRINT_RAW`: every ext-ssh2 release returned the 16 raw
  bytes of the MD5 digest for it, so a SHA-256 pin never matched, and
  the mismatch message and the `actual` log context held binary. The
  client now asks the ext-ssh2 adapter for the real flags (`Sha256` is
  `SSH2_FINGERPRINT_SHA256`, `4`, new in ext-ssh2 1.6.1), and checks a
  pin before the retry loop and before any session is opened.
  - Who sees a change: everyone who sets `expectedFingerprint`.
    - With ext-ssh2 1.6.1 or later, a SHA-256 pin (the default
      algorithm) now connects.
    - With an older ext-ssh2, a SHA-256 pin is refused at once with
      `ConfigurationException` naming ext-ssh2 1.6.1 and
      `FingerprintAlgorithm::Sha1`, instead of a
      `ConnectionException` after the retries.
    - `Hex` pins may be written in any letter case, with `:`
      separators and one leading label of the algorithm (`MD5:`,
      `SHA1:`, `SHA256:`), so `ssh-keygen -l -E md5`'s output and the
      README's colon form work as printed.
  - What stops working: a pin of the raw MD5 bytes under the `Sha256`
    label, the only pin the default accepted so far. It is now a
    `ConfigurationException` (a SHA-256 pin is 64 hex digits); pass
    `FingerprintAlgorithm::Md5` with `FingerprintEncoding::Raw` for it.
  - A pin of the wrong shape is a `ConfigurationException` before
    connecting: a `Hex` pin must be exactly 32, 40 or 64 hex digits for
    `Md5`, `Sha1` or `Sha256`, and a `Raw` pin exactly 16, 20 or 32
    bytes. OpenSSH's `SHA256:<base64>` form (`ssh-keygen -l`) is
    refused with a message that asks for the hex digest. A
    `ConfigurationException` is never retried.
  - `Raw` pins are compared byte for byte; they used to be lowercased
    on both sides like hex.
  - The mismatch message and its log context hold lowercase hex only
    (`bin2hex()` of a raw digest).
  - A pin matches only the key type the session negotiates. Without a
    `securityProfile`, libssh2 may pick a server's ECDSA or RSA key
    over its ed25519 one, so the README's pinning examples, which hash
    the ed25519 key, pass `SecurityProfile::Modern` (ed25519 host keys
    only).
  - The enum values do not change (`Md5 = 0`, `Sha1 = 1`,
    `Sha256 = 2`; `Hex = 0`, `Raw = 2`): they are this library's
    identifiers, not ext-ssh2 flags. Code that passes `->value` to
    `ssh2_fingerprint()` itself has the same bug.
  - `Ssh2FunctionsInterface` (internal, see
    [COMPATIBILITY.md](COMPATIBILITY.md)) has a new method,
    `fingerprintFlags()`: a custom implementation of that test seam
    needs it.
  - `examples/04-retry-policy.php` defines its decorator again: it
    lacked `sftpRealpath()` and the new method, so PHP refused the
    class.

* The local prefix (`setLocalPrefix()`) follows one rule (#38): it
  applies to the local destination of `download()`, `resumeDownload()`,
  `scpDownload()` and `downloadDirectory()`, never to an upload's local
  source, and an absolute local path (one that starts with `/`)
  bypasses it. A relative path still gets the prefix prepended
  verbatim, with no separator added.
  - Who sees a change: callers who set a local prefix and pass a local
    name starting with `/` to `download()`, `resumeDownload()` or
    `scpDownload()`. That name used to be appended to the prefix, which
    failed, or wrote under the prefix when the doubled directory
    existed. Now it is used as given.
  - `downloadDirectory()` with a local prefix created its directories
    without the prefix while the files went under it, so every file
    failed (with an absolute `$localDir` too, as a doubled path), and
    its `ConflictPolicy::Skip` and `Fail` looked for an existing file
    without the prefix, so `Skip` overwrote files under it. Its
    directories, files and conflict check now all use
    `<prefix><localDir>`, or `$localDir` itself when it is absolute. An
    empty `$localDir` is still refused with `ConfigurationException`,
    with a new message.
  - Uploads: no change. `upload()`, `resumeUpload()`, `scpUpload()` and
    `uploadDirectory()` read their local path as given, as they always
    did; the docblocks and the README now say so instead of promising
    the prefix there.

* A retry of `uploadStream()` or `downloadStream()` starts again where
  the caller's stream was when the call began (#40). Each retry used to
  go on from wherever the failed attempt had left the stream, so after a
  failure in the middle of the copy an upload's retry sent only the rest
  of the source and renamed that truncated partial into place, and a
  download's retry wrote the whole file again after the bytes the failed
  attempt had already written into the sink. Both returned normally.
  - Who sees a change: callers of `uploadStream()` or `downloadStream()`
    with the default retry policy (or any policy that retries) whose
    copy failed in the middle. A seekable stream (`php://memory`,
    `php://temp`, a file, unless it is a download sink opened in append
    mode) is now sought back to its start position and sent again from
    there; until now it went out truncated (upload) or twice
    (download), and the call returned normally.
  - A stream that cannot seek back (HTTP or S3 bodies, sockets) is no
    longer retried once the failed attempt read a byte from it
    (upload) or wrote one to it (download): the call throws that
    attempt's exception, the same one `NoRetryPolicy` gives.
  - A download sink opened in append mode (`'a'`, `'a+'`) is not
    retried once the failed attempt wrote a byte to it either:
    `fseek()` succeeds on it, but every write goes to its end, so a
    retry used to append the whole file after the failed attempt's
    bytes. An upload source opened `'a+'` reads and seeks normally and
    is retried from its start.
  - A pipe (`STDIN` or `STDOUT` connected to a shell pipe, a FIFO, a
    `proc_open()` pipe) has no position in PHP (`ftell()` is false on
    it), so it is not retried once an attempt's copy reached it, even
    before a byte moved. Until now such a retry went on from where the
    failed attempt had left the pipe.
  - A failure before the copy began (a remote file that would not
    open) is still retried, for every stream, pipes included.
  - `uploadStream()` callers who pass `$expectedSize` got a non-retryable
    `Stream length mismatch` after such a retry. A seekable stream now
    arrives whole; one that cannot seek back fails with the attempt's
    own exception instead.
  - A policy that gives up leaves the stream where the failure left it,
    as before: the client seeks only before a retry it will make.

* `resumeDownload()` with an explicit `$offset` writes from that offset
  (#57). It opened the local file for appending and never cut it, so the
  downloaded bytes went to the file's end wherever the offset pointed.
  With the size check off, the default, the call returned normally with
  a damaged file; with it on, the call reported "File size mismatch" and
  left the same damaged file.
  - Who sees a change: callers of `resumeDownload()` who pass an offset
    above 0.
    - A local file longer than the offset is cut back to it. The bytes
      used to go to the file's end.
    - A retry after a failure in the middle of the copy starts at the
      offset again. It used to append the bytes a second time.
    - An offset beyond the local file's size is a
      `ConfigurationException`, also for a missing file and for a target
      without a size such as `php://output`. The call used to write the
      tail there, and then return normally with the size check off or
      report "File size mismatch" with it on.
    - An offset equal to the remote size no longer returns early when
      the local file has another size.
    - A destination that is longer than the offset and cannot be cut (a
      stream wrapper without truncate support) fails with
      `TransferException`.
  - A null offset behaves as before. So does offset 0, except for an
    empty remote file: a local file that held data is now emptied, where
    the call used to leave it.

* `downloadDirectory()` and `walk()` no longer lose entries when the SSH
  session drops (#56). ext-ssh2 returns the same `false` for a refused
  request and for a dead session, and the directory operations took
  every `false` for the server's answer. A drop between two entries
  sent everything that was left to `DownloadResult::$skipped`, or made
  `walk()` yield it as `EntryType::Other`; a drop inside a listing cut
  the list short. The call then returned normally.
  - Who sees a change: callers of `downloadDirectory()` or `walk()` with
    the default retry policy (or any policy that retries) whose session
    drops between two entries, inside a listing or before the call. The
    client now reconnects and goes on, and the whole tree arrives. Such
    a call used to return normally with entries missing, skipped or
    typed `Other` (or files without a size), or to throw, depending on
    where the drop fell.
  - When the policy gives up (`NoRetryPolicy`, a server that stays
    away), both throw `ConnectionException`. `downloadDirectory()` with
    `bestEffort` returns instead and has the entries it could not reach
    in `failures`; only a failed listing of `$remoteDir` itself still
    throws. Once the policy has given up on the reconnect, the remaining
    entries fail at once and do not wait for the policy again.
  - `getFileList()` throws `ConnectionException` on a session that
    dropped before or during the call. It used to return a partial list,
    or to say that the directory does not exist. It is not retried.
  - `download()`, `downloadStream()`, `resumeDownload()` and
    `scpDownload()` (#55) reconnect when the session dropped before the
    call; they used to fail with "Remote file does not exist". With
    file-size verification on, `upload()` and `resumeUpload()` reconnect
    when it dropped before their size check, which used to report a size
    mismatch. Where the policy gives up (`NoRetryPolicy`, a server that
    stays away), these calls now throw `ConnectionException`; 1.0.2 threw
    `TransferException`. A drop inside a file is still a
    `TransferException` with `NoRetryPolicy`, as in 1.0.2.
  - `removeDirectoryTree()` is still never retried. A session that drops
    while it lists or classifies an entry is now a
    `ConnectionException`; it used to be a `RemoteFilesystemException`,
    which a drop that first shows in an unlink or rmdir still is.
  - `DownloadResult::$bytesTransferred` adds up the sizes of the local
    files and no longer misses the last file before a drop.
  - An entry that a live server cannot stat is still `Other` and still
    in `skipped`. Without a drop, the cost is one more stat per listed
    directory and one fewer per downloaded file.

* With a remote hasher installed, `resumeDownload()` compares a finished
  file before it returns (#59). A call on a local file that already had
  the remote size never asked the hasher, so a damaged file that one
  call reported as "Checksum mismatch" passed on the next one. An empty
  remote file with no local file counted as finished too, and no file
  was created.
  - Who sees a change: callers of `resumeDownload()` with
    `setRemoteHasher()`.
    - A finished local file that differs from the remote one is a
      "Checksum mismatch" on every call. It used to be reported once,
      and the next call returned normally. `offset: 0` downloads the
      file again.
    - A retry after a failed hash asks the hasher again. It used to
      return without a comparison.
    - A matching finished file is still not downloaded by
      `resumeDownload()` itself; the cost is the hash (with
      `RedownloadRemoteHasher`, a download into a temporary file).
  - Everyone, hasher or not: an empty remote file now creates the
    missing local file. A local path where that is not possible is a
    `TransferException`, as it already was for a non-empty file: a
    directory, or a path whose folder is missing or not writable. So is
    a target without a size, such as `php://output`, with the size check
    on or a hasher installed. All of these used to return normally.

* `resumeUpload()` with an offset above 0 checks the open partial before
  it writes (#58). An offset beyond the partial's end left zero bytes in
  the gap, and a partial longer than the local file kept its tail; the
  call renamed that file into place and returned normally. Both are a
  `ConfigurationException` now, thrown before a byte is sent, and the
  partial and the destination stay as they are. `offset: 0` uploads the
  whole file again. The local file's size is no longer taken from PHP's
  stat cache.
  - Who sees a change: callers of `resumeUpload()`.
    - An explicit offset beyond the partial's end is refused. For a local
      file `0123456789`, offset 6 on a partial `012` uploaded
      `012\0\0\06789`, also with the size check on, and offset 10
      uploaded `012`.
    - So is a partial longer than the local file: offset 4 on a 14-byte
      partial uploaded all 14 bytes.
    - With the size check on, the last two were a `TransferException`
      ("File size mismatch").
    - In 1.0.2 such a file reached only a destination that did not exist
      yet: an OpenSSH server refused the rename onto an existing one.
      Since #34 an existing file is replaced too.
    - A local file that grew after PHP last read its size no longer fails
      with "File size mismatch" (size check on) or "Resume offset ...
      exceeds local file size" (null offset). One that shrank is compared
      with its new size.
    - A resumed attempt above offset 0, with a null offset too, costs one
      more SFTP request. A server that refuses that request is not
      checked.

* `uploadDirectory()` no longer takes a dead session for "the file is not
  there". ext-ssh2 answers a stat with the same `false` for both, so after
  a drop `ConflictPolicy::Skip` and `Fail` took the existing files for
  missing and sent them. The client now asks whether the session is alive,
  reconnects and asks again, for the conflict check and for each directory
  it creates (#55).
  - Who sees a change: anyone whose session drops before or during
    `uploadDirectory()`. 1.0.2 took existing files for missing too: with
    atomic uploads (the default) their upload then failed at the rename,
    and with atomic uploads off they were overwritten. After a reconnect
    1.0.2 failed with `unable to create remote directory` at the next
    subdirectory, and a `$remoteDir` that was not there yet was not created
    when the session had dropped before the call.
  - Where the policy gives up, the call throws. After a failed reconnect
    that is a `ConnectionException`. With `NoRetryPolicy` it is one when the
    drop shows at `$remoteDir`, at a subdirectory, at a conflict check or at
    a file's size check or first rename. A drop that shows while a file is
    opened or copied is still a `TransferException` there, as in 1.0.2.
  - With `bestEffort` the call returns and has the entries in `failures`.
    One case is new: when the policy gives up while `$remoteDir` itself is
    checked or created, the call throws `ConnectionException`. 1.0.2
    returned there, with every entry in `failures`. Once the policy has
    given up on the reconnect, the remaining entries fail at once and do
    not wait for the policy again.
  - Where the policy gives up, the exception class changed. 1.0.2 threw
    `RemoteFilesystemException` when a directory came next after the drop.
    With `NoRetryPolicy` it threw `TransferException` when a file came next,
    and at the first rename of `upload()`, `uploadStream()` and
    `resumeUpload()`. These are `ConnectionException` now, except for a file
    that is opened or copied with `NoRetryPolicy`.
  - The cost is one more request for each file that is not there yet under
    `Skip` and `Fail`, and for each directory that is created.

* `walk()` with `SymlinkPolicy::Follow` enters symlinked directories (#62).
  Its cycle check needed the device and inode number of a link's target,
  which SFTP does not transmit. Every link to a directory was left out
  with everything behind it, and only a `debug` record said so. The client
  now asks the server for the path the link resolves to (`REALPATH`).
  - Who sees a change: callers of `walk()` with `Follow` on a tree that
    holds a link to a directory. The link is now a `Directory` entry and
    its contents are listed under the link's path. That includes links
    that lead out of `$remoteDir`, and each of several links to one
    directory.
  - A link to a directory the walk is already inside is a cycle. It is
    left out and logged at `debug`.
  - A link to a directory that cannot be listed ends the walk with
    `RemoteFilesystemException`, as a real directory like that does. 1.0.2
    left the link out.
  - Some servers do not resolve links when they answer `REALPATH` (Go's
    `pkg/sftp` is one). There the link is listed as `EntryType::Symlink`
    and not entered, with a `notice` record.
  - Directories that link to each other are listed once for every path
    that leads to them: 6 directories that hold one file each and link to
    the other 5 give 3912 entries.
  - A server that refuses every `REALPATH` request ends the walk with
    `ConnectionException`, also on a tree with no links: the client uses
    that request to check that the session is alive. 1.0.2 walked such a
    tree.
  - The cost is one request per link to a directory, besides listing what
    is behind it.

* `walk('/')` and `downloadDirectory('/', ...)` work. Both threw
  `InvalidPathException` ("Remote path must not be empty."), because the
  trailing slash was trimmed off before the directory was listed (#71).
  - Who sees a change: callers that pass `/`. In a chroot that is
    everything the user has; without one it is the server's whole file
    system.
  - `removeDirectoryTree('/')` still throws `InvalidPathException` and
    deletes nothing.

* `uploadDirectory()` with `SymlinkPolicy::Follow` uploads a directory
  under every path that leads to it (#76). It entered each local directory
  once per call: of a directory and a link to it, only the one the disk
  listed first was uploaded. The other was recorded in `skipped` as a
  cycle, which it was not, and a real directory could be missing on the
  server while its files were there under the link's name.
  - Who sees a change: callers of `uploadDirectory()` with `Follow` on a
    tree in which two paths lead to one directory, such as `releases/1`
    and a link `current` to it, or two links to one directory. More files
    are sent, and `filesTransferred` and `bytesTransferred` count a file
    once for each path.
  - Look before you upgrade if the server has a link of its own under one
    of these names, such as `current` to an older release: the files now
    go through it and replace those in the directory it points to.
    `ConflictPolicy::Skip` and `Fail` keep them.
  - A directory the upload is inside already is still left out and
    recorded with ` (cycle)`.
  - Directories that link to each other are uploaded once for every path
    that leads to them: 6 directories that hold one file each and link to
    the other 5 give 1956 files, where 1.0.2 sent 6.

* With a remote hasher installed, `upload()` and `resumeUpload()` compare
  the file before they move it onto the destination (#83). The comparison
  ran afterwards, so a file that failed it was at the destination already,
  and where an atomic upload had replaced a file there (#34 above), the
  good one was deleted by then.
  - Who sees a change: callers with `setRemoteHasher()`.
  - After a mismatch the destination is as it was before the call. 1.0.2
    left the wrong file at a new path.
  - The same when the hasher itself fails, for example without `sha256sum`
    on the server. The file used to be in place when the call threw.
    `resumeUpload()` keeps its `.resume` partial then, and the next call
    only asks the hasher again.
  - After a mismatch `resumeUpload()` has no partial, as before: a call
    without an offset sends the whole file.
  - A failed hash that is retried no longer meets our own file. 1.0.2 was
    refused at the rename there.
  - A custom `RemoteHasherInterface` that looks a digest up by file name
    now sees the partial's name and has to be changed.
  - Unchanged: downloads, and `upload()` with atomic uploads off.

* A refused host key ends `connect()` at the first handshake and has an
  exception class of its own, `HostKeyVerificationException` (#82). A
  wrong `expectedFingerprint`, a key that does not match the `known_hosts`
  file and an unknown host under `UnknownHostPolicy::Reject` were retried
  like a network error. With the default policy that made 6 handshakes
  with about 6 seconds of waiting between them, and the exception was the
  same class as for a server that is down.
  - Who sees a change: callers of `connect()` with a pin or a
    `known_hosts` file, and a policy that retries (the default one does).
    A refused key now fails after one handshake, with one log record
    about it instead of six.
  - The new class extends `ConnectionException`, so
    `catch (ConnectionException)` still catches it. Catch the new class
    first to tell a refused key from a failed connection.
  - Look before you upgrade if several servers with different keys answer
    under one name and you pin one of them: a retry could reach the right
    one, and now the first wrong key ends the call. Use a `known_hosts`
    file with all their keys instead of the pin.
  - When a session drops and the reconnect meets another key, that is one
    handshake, as before, and the exception is now the new class. In a
    `bestEffort` `downloadDirectory()` only the first failure has it. The
    entries after it have no session and fail with `ConnectionException`.
  - A host key that cannot be read is still a plain `ConnectionException`
    and still retried.

* An upload whose SSH session drops no longer leaves its
  `.{basename}.partial-{hex}` file on the server (#85). The client tried
  to delete it over the session that had just died, and the retry then
  wrote a partial of its own. The client now deletes it on the new
  session, before the next attempt sends anything.
  - Who sees a change: callers with atomic uploads (the default) whose
    session drops during an upload. 1.0.2 left one hidden
    `.{basename}.partial-{hex}` file for every drop, also when the call
    returned normally, and logged nothing.
  - A partial that stays on the server is logged now, as
    `SFTP partial cleanup failed` at `warning`: when no attempt follows
    the drop, and when the server refuses the delete. A refused delete
    was silent too. When no attempt follows, the warning can name a file
    that is not there: the client cannot ask a dead session whether the
    partial was created, or moved into place already.
  - A delete that answers `false` costs a stat of the partial, and a
    `REALPATH .` when that stat says nothing: a file that is not there
    gets the same `false` as a refused delete. A server that refuses
    `REALPATH` looks like a dropped session to this check: there every
    attempt whose open failed gets the warning, also when the call
    succeeds in the end.
  - Files that earlier versions left are not deleted. Look for hidden
    names with `.partial-` and eight hex digits.
  - Unchanged: uploads with atomic uploads off, and the `.resume` partial
    of `resumeUpload()`, which is kept for the next call.

* A call whose SSH session drops waits for the server as long as the
  retry policy allows (#84). The client made one reconnect, before the
  policy's delay, and ended the call when that one failed. A server that
  was away for 0.3 seconds therefore ended an `upload()`, although the
  default policy allows 5 retries. The client now reconnects after the
  delay, and a reconnect that fails is a failed attempt like any other.
  - Who sees a change: callers with a policy that retries (the default
    one does) whose session drops while the server cannot be reached for
    a moment. The call now finishes where it used to throw. So does
    `connect()` on a client whose session is dead.
  - When the server does not come back, the call fails after the whole
    policy and no longer at the first reconnect. With the defaults that
    is about 6 seconds. A host that does not answer at all adds up to
    `timeoutSeconds` for each of the 5 reconnects. Without
    `timeoutSeconds` that is PHP's `default_socket_timeout` (60 seconds).
  - `upload()`, `download()` and the other single transfers throw
    `ConnectionException` at once on a client without a session: one that
    never connected, was closed, or lost its session in an earlier call
    that ended on a failed reconnect. They used to wait through the whole
    policy first. Call `connect()` again there.
  - Unchanged: a rejected login or a refused host key at a reconnect ends
    the call at once, and `NoRetryPolicy` makes no reconnect.

* A `connect()` that fails leaves the client without a session (#94). It
  kept the session the client had: a caller that caught the exception of
  a `connect()` to a second server and went on worked on the first one,
  while the log named the second. The next file or transfer call now
  throws `ConnectionException` ("Call connect() first") at once.
  - Who sees a change: callers that catch the exception of a `connect()`
    on a connected client and go on without another one. That includes a
    `connect()` to the same server, for example to renew the session.
    Call `connect()` again there, also to go back to the first server.
  - A `connect()` that is refused before it connects (a malformed pin, a
    SHA-256 pin with an ext-ssh2 older than 1.6.1, a credentials loader
    that throws) leaves the client on its server.

* `close()` in a progress listener no longer crashes PHP (#97). With
  ext-ssh2 before 1.6.0 it ended the process, because the session was
  disconnected under the transfer's open stream. The transfer now stops
  before its next chunk and throws `ConnectionException` ("Call connect()
  first"), and the session ends when the transfer is over. A `close()` in
  a signal handler while a transfer runs does the same.
  - Who sees a change: callers with ext-ssh2 1.6.0 or later, where this
    did not crash. A `close()` in `started()` or in the middle of a copy
    gave them a `TransferException`; it is a `ConnectionException` now.
    After a `close()` and a `connect()` in one listener the transfer goes
    on instead of failing. With atomic uploads off, a `close()` after the
    last chunk let the upload return; it throws now.
  - A `connect()` in a listener that fails stops the transfer in the same
    way, since the client has no session then (#94 above). 1.0.2 finished
    the transfer on the old session. After a `connect()` that works the
    transfer goes on, as before.
  - An upload stopped in the middle of the copy leaves its `.partial-`
    file on the server. Throw from the listener instead, and the client
    deletes it.
  - `connect()` on a connected client ends the session it replaces. With
    ext-ssh2 before 1.6.0 that session stayed on the server until the PHP
    process ended, if the client had listed a directory or called
    `fileExists()` before.

* `close()` in a signal handler no longer crashes PHP in the calls that
  are not transfers (#102): `getFileList()`, `removeDirectoryTree()`,
  `remove()`, `rename()`, `fileExists()`, `stat()`, `makeDirectory()`,
  `removeDirectory()` and `ping()`. With ext-ssh2 before 1.6.0 a SIGTERM
  handler that closed the client while one of them ran could end the
  process. `getFileList()` and `removeDirectoryTree()` now stop and throw
  `ConnectionException`, unless nothing was left to read. The other calls
  finish once their first request is out. The session ends after the call.
  - Who sees a change: callers with ext-ssh2 1.6.0 or later, where this
    did not crash. `remove()` and `rename()` could throw
    `RemoteFilesystemException` and leave the file as it was; they finish
    now. `getFileList()` could return only some of the names or none, and
    `removeDirectoryTree()` threw `RemoteFilesystemException`.
  - `removeDirectoryTree()` also stops when the handler connects again.
    It used to go on over the new session, and when that was on another
    server it could delete files under the same path there.

* `uploadDirectory()` no longer ends with one of PHP's own exceptions when
  a sent file is gone or a local directory cannot be read (#105).
  - A progress listener may move, delete or change a file in
    `completed()`. The file counts in `filesTransferred`, and
    `bytesTransferred` has the bytes that were sent for it. The size used
    to be read from disk after `completed()`: for a file that was gone the
    call threw `RuntimeException` and sent no further file, and with
    `bestEffort` the file was counted in `filesTransferred` and listed in
    `failures`.
  - A local directory that cannot be read is a `ConfigurationException`
    with the path and PHP's reason in its message. It was an
    `UnexpectedValueException`, which `catch (SshException $e)` does not
    catch. With `bestEffort` a subdirectory like that is one entry in
    `failures`, as before; for `$localDir` itself the call still throws.
  - Who sees a change: code that catches `UnexpectedValueException` around
    `uploadDirectory()`, or looks for it in `exceptionClass`, has to look
    for `ConfigurationException`.

* `close()` in a signal handler also stops a call that has no session at
  that moment (#104): `connect()` while it opens a session or waits for
  its next attempt, and every retried call while it reconnects after a
  drop. The `close()` was ignored there. The call connected, went on to
  its end and returned normally, and the client was connected again. It
  now makes no further attempt and throws `ConnectionException` ("Call
  connect() first").
  - Who sees a change: callers that close the client in a signal handler.
    `connect()` could return normally after that, with an open session. A
    transfer closed in the delay before a retry throws at once; it used to
    wait through the rest of the policy first, about 6 seconds with the
    defaults.
  - After a `close()` and a `connect()` in one handler the call goes on
    over the new session. It could open another one in its place.
  - A `connect()` to another server in a handler no longer changes how the
    host key of the first one is checked. The first server's key could be
    compared with the second one's pin, or not be checked at all before
    the login.

* `uploadStream()` no longer takes a source that has no data ready for
  one that has ended (#115). A non-blocking stream gives an empty read
  when its next bytes have not arrived yet. The client took that for the
  end of the source, moved an empty or cut-off file into place and
  returned normally. The call now throws `TransferException`, is not
  retried, and moves nothing into place.
  - Who sees a change: callers that pass a non-blocking stream whose next
    bytes have not arrived at one of the reads, such as a socket after
    `stream_set_blocking($stream, false)` or, with ext-ssh2 1.6.1, the
    stream of `ssh2_exec()`. Call `stream_set_blocking($stream, true)`
    before the upload. A non-blocking stream that has all its data and
    has ended is sent as before.
  - With atomic uploads off, the bytes sent so far stay at the
    destination.
  - The docblock, the README and `examples/07-stream-from-s3.php` name
    `$expectedSize` for HTTP and S3 sources. PHP reports a normal end
    when the server closes the connection early, and only a known size
    shows that the file is cut off. A size mismatch is a
    `TransferException`; the docblock said `ConfigurationException`.

* `connect()` with `timeoutSeconds` no longer opens a second connection
  (#114). To see whether the port answers, it opened one of its own before
  every attempt and closed it at once. OpenSSH 9.8 and later counts that
  as a client that never logs in (`PerSourcePenalties`, on by default) and
  refuses the client's address for a while when it happens too often:
  about 17 `connect()` calls in quick succession were enough, or 20
  processes that connect in the same moment. `connect()` then failed with
  "Could not connect", although nothing was wrong with the login. The
  limit now applies to the TCP connect of the SSH session itself.
  - Who sees a change: callers that pass `timeoutSeconds`. With an IPv6
    address as the host (`::1`) their `connect()` always failed; it
    connects now.
  - When the server cannot be reached the message is `Could not connect to
    HOST:PORT (TCP connect timeout: N s).` It no longer says why
    ("Connection refused", "Connection timed out"), since ext-ssh2 does not
    tell. Each such attempt is also logged as `SSH connect failed
    (transport)`, as it is without `timeoutSeconds`.
  - The limit is set through PHP's `default_socket_timeout`, for the time
    of the connect only. Where a script cannot change that option
    (`php_admin_value`, or `ini_set()` in `disable_functions`), its
    configured value is the limit and `timeoutSeconds` has no effect.
  - A negative `timeoutSeconds` no longer falls back to
    `default_socket_timeout`. It sets no limit of PHP's, so a host that
    does not answer is given up only when the operating system gives up
    (about two minutes on Linux by default).

### Improvements

* `SftpClient::setRequestTimeout()` ends the wait for a server that stops
  answering while its connection stays open (#116). Every call blocked
  without end there: `connect()`'s `timeoutSeconds` covers only the TCP
  connect, and the retry policy saw no failure. With a limit set the
  request fails, and a retried call goes on over a new session.
  - Who sees a change: only callers that use it. The default, `null`, waits
    without end as before. A limit needs ext-ssh2 1.5.0 or later
    (`ssh2_set_timeout()`). With an older one the setter throws
    `ConfigurationException`, and the library's floor stays at 1.4.
  - The limit is for each request, not for a whole call, and a call can
    take several times the value before it ends. The README names 10
    seconds as the lowest value for a slow line.
  - After a request without an answer the session counts as dropped, and
    nothing is asked over it any more, also when the server comes back.
    libssh2 gives a late answer to the next request of the same kind:
    `stat()` would return the size of the file asked for before, and
    `remove()` would report a file as deleted that is still there.
  - A login without an answer is an `AuthenticationException` with a message
    of its own. It is not retried, and the `AuthFailureRateLimiter` counts
    it.
  - With a limit set, a recursive `makeDirectory()` sends the request for
    each level by itself. ext-ssh2 returns only the last answer.
  - The SSH handshake inside `connect()` and the output of
    `ShellSumRemoteHasher`'s command still have no limit.
  - `setRequestTimeout()` and `getRequestTimeout()` are on the class, not on
    `SftpClientInterface`. `Ssh2FunctionsInterface` (internal, see
    [COMPATIBILITY.md](COMPATIBILITY.md)) has two new methods,
    `supportsTimeout()` and `setTimeout()`: a custom implementation of that
    test seam needs them, as `examples/04-retry-policy.php` shows.

### Testing & CI

* Unit suite: `ConnectKnownHostsTest` pins the flags `HostKeyVerifier`
  passes to `ssh2_fingerprint()` (`1`, SHA-1 | HEX) instead of stubbing
  `fingerprint()` for any arguments, and a new test checks `tofuAppended`
  on `HostKeyVerifier::verify()`'s return value directly, true on a fresh
  TOFU append and false on the next call for the same host (#44).

* Functional suite: `connect.feature` pins the fixture's real host key,
  read with `ssh-keyscan`, under `SecurityProfile::Modern`: its SHA-1 in
  upper case with colons connects, and its SHA-256 with the defaults
  connects where ext-ssh2 has `SSH2_FINGERPRINT_SHA256` and is refused
  with `ConfigurationException` otherwise (the step prints which).
  The mismatch scenario uses a wrong 40-digit SHA-1 pin (#33).

* Functional suite: `atomic-and-resume.feature` replaces an existing
  file with `upload()`, `uploadStream()` and `resumeUpload()` on both
  fixtures and lists the directory with its hidden entries to show that
  no partial or backup is left, and an upload onto a directory leaves
  the directory where it was. `directory-policies.feature` has an
  `onConflict=Overwrite` scenario in place of the note that said stock
  OpenSSH refuses the overwrite. The "no remote partial file is left
  behind" step also looks for `.backup-` siblings (#34).

* Functional suite: the `atmoz/sftp` fixture gives the user a home
  directory inside its chroot, so its SFTP session starts in
  `/home/tester` instead of `/` (the OpenSSH fixture starts in
  `/config`). Neither server's login directory is `/` any more, and a
  new `readme.feature` scenario writes, reads, stats, checks and lists a
  file under a relative name on both.

* Functional suite: `fault-injection.feature` downloads a directory on a
  session that toxiproxy reset before the call (#56).

* Functional suite: `fault-injection.feature` uploads a file while the
  proxy refuses the first two reconnects. A step enables the proxy again
  at the client's third retry (#84).

* Functional suite: `fault-injection.feature` has three scenarios with a
  request timeout. An upload arrives although the server goes silent in the
  middle of it, a late answer to one `stat()` is not returned by the next
  one, and a slow line is not taken for a silent server. With an ext-ssh2
  before 1.5.0 they check that the setter refuses the value, and go on over
  a healthy line (#116).

* Functional CI legs pull the fixture images before starting them, one
  image at a time with up to four attempts 10, 30 and 60 s apart
  (`tests/functional/bin/pull`; each failed attempt is a warning in the
  log). ghcr.io, which also serves `lscr.io/linuxserver/openssh-server`,
  throttles anonymous pulls at busy hours, and a single throttled
  request used to fail the leg before any scenario ran: 3 of the 10
  nightlies up to 2026-12-20 went red that way on unchanged code.

* `CredentialsTest::testDebugInfoRedactsSensitiveFields` now compares
  the whole `__debugInfo()` array instead of searching the `print_r()`
  dump for the passphrase `pp`. The dump also prints the two key file
  paths, and `tempnam()` (or the temp directory's own path) can contain
  `pp` by chance, which failed the test on a correct `Credentials`
  object (#39).

* The Behat suite now runs in strict mode, set in `behat.php`'s
  `default` profile: a step with no definition or a pending step fails
  the run, in CI and in `composer behat`. `behat --dry-run` now exits 1
  even when every step is defined, so a check that a renamed step
  still matches needs to read the dry run's summary line (`N steps (N
  skipped)`, with no `undefined`), not its exit code (#52).

* `composer rector` loads its configuration again. `rector.php` named
  `SetList::EARLY_RETURN`, a constant Rector 2.9.0 removed. That set was
  already empty in 2.7.0, the lowest release `composer.json` allows, so
  no rule is lost (#60).

* The mutation job tries every mutant again. `phpunit.xml.dist` asked
  for path coverage in every coverage run, which slowed the suite about
  25 times, and Infection skips a mutant whose covering tests took 30
  seconds or more in its initial run: 102 to 646 of about 1800,
  depending on the runner. Path coverage is now asked for with
  `--path-coverage`, as CI's unit legs do. The gates in
  `infection.json5` go from 90 / 91 to 93 / 94 (#75).

* Unit suite: a finished test's `SftpFixture` no longer unregisters the
  running test's `ssh2.sftp` wrapper. A fixture held in a reference
  cycle is destroyed whenever PHP collects it, possibly in a later test,
  and its destructor removed the wrapper that test had registered, so a
  stream opened after that failed. Now only the active fixture
  unregisters it; a late one still deletes its own directory (#88).

* Unit suite: a client that an earlier test left in a reference cycle
  can no longer turn a later test risky. PHP could destroy it in the
  middle of that test, the lines of its destructor then counted for the
  test's coverage, and `beStrictAboutCoverageMetadata` with
  `failOnRisky` turned CI red on correct code. `phpunit.xml.dist` sets
  `controlGarbageCollector`, so PHPUnit switches PHP's automatic
  collection off and collects between tests, after every 100th (#93).

* The mutation job no longer counts mutants as killed that no test
  noticed. Infection loads a mutant through a `file://` wrapper of its
  own, which hides paths without read permission and links without a
  target, and under which `proc_open()` cannot open a file as a
  process's output. Ten tests need one of these, so they failed for
  every mutant, and about 145 mutants passed as killed.
  `tests/bootstrap.php` now loads `src/` through that wrapper and then
  gives the tests PHP's own back. `KnownHostsFile` and `StreamCopier`
  got the tests that were missing. The score was 96 % and is 88 % now,
  so the gates in `infection.json5` go from 93 / 94 to 86 / 86 (#109).

* Unit suite: tests for the gaps the mutation job shows since #109.
  Among them: a skipped link that ends an upload or a `walk()`, an old
  answer from PHP's stat cache in `fileExists()` and
  `removeDirectoryTree()`, calls that no longer check their remote path,
  a commented-out `known_hosts` line that is trusted, and an empty file
  reported as one byte. The library itself is unchanged. The score goes
  from 88 % to 91 %, and the gates in `infection.json5` from 86 / 86 to
  89 / 89 (#110).

### Documentation

* `CONTRIBUTING.md`'s changelog rule names a heading for each kind of
  change: `### Bug fixes` / `### Improvements`, `### Testing & CI`,
  `### Dependencies` and `### Documentation`. It named only the first
  two, which no 1.x section has used. `COMPATIBILITY.md`'s list of
  the dockerised fixture's files names `bin/pull` too.
* `AGENTS.md` matches the tree and this changelog again: it links the
  "Original modernization pass" section, describes `src/Progress/` and
  this file as they are since 1.0.0, says that `SftpClient` hands
  authentication to `AuthDispatcher`, lists the collaborator classes
  in its source layout and gives no Behat scenario count.
* `examples/04-retry-policy.php` injects a failed first `connect()`
  instead of a failed `sftpRename()`, since #34 made the rename
  message no longer match `RetryClassifier`'s allowlist (`#33`'s
  changelog entry already notes that the example loads again).
  A failed connect is a `ConnectionException`, which is retried
  whatever its message says, so the example shows a retry again: one
  `retry decision` line between the connect section and
  `connect completed.` (#42).
* `UnknownHostPolicy::TrustOnFirstUse`'s docblock and the step of the
  first `known-hosts.feature` scenario named the keytype of the
  trust-on-first-use entry `sha256-fpr`. The library writes `sha1-fpr`
  with the lowercase hex SHA-1 fingerprint, as `README.md` and
  `SECURITY.md` already said, and the step already checked for such a
  line; both now say `sha1-fpr` (#51).
* The docblocks of `DownloadResult::$skipped` and `RemoteEntry::$path`
  promised absolute remote paths. The paths are built on the
  `$remoteDir` given to `downloadDirectory()` or `walk()`, so a
  relative one gives relative paths, and the docblocks now say so
  (#74).
* The docblock of `fileExists()` said that the method never raises. It
  throws `ConnectionException` on a client without a session and
  `InvalidPathException` for a path that `PathValidator` refuses, as
  1.0.2 did, and the docblock now says so. Since #94 above, a client
  whose `connect()` to a server failed has no session either. The
  docblock also names what `false` can mean besides "nothing there": a
  link whose target is missing, a path the server does not let the user
  look at, a dropped session, a login directory the server did not
  report (#99).

## 1.0.2 — 2026-10-23

Release-tooling fix only: no library code changes since 1.0.1.

### Testing & CI

* Release workflow: the QA job passes PHPUnit an absolute
  `--coverage-clover` path, as `ci.yml` already did. The relative path
  resolved inside `scratch/` (the test bootstrap chdirs there), so the
  coverage gate failed with "Clover file not found" and the v1.0.1
  GitHub Release had to be published by hand.

## 1.0.1 — 2026-10-23

First published 1.x release. 1.0.0 was prepared but never tagged, so
1.0.1 is the first release that ships it. Coming from 0.4.x,
read the [1.0.0 notes](https://github.com/ideaconnect/idct-sftp-client/blob/master/CHANGELOG.md#100--2026-05-20)
and [Upgrading from 0.x](https://github.com/ideaconnect/idct-sftp-client/blob/master/README.md#upgrading-from-0x)
first: 1.0 is a ground-up rewrite with breaking changes.

Over 1.0.0 itself there are no library code changes. This release
brings CI back to green and refreshes the toolchain.

### Testing & CI

* Functional suite: the S3 fixture behind `s3-stream.feature` and
  `examples/07-stream-from-s3.php` is now Adobe S3Mock
  (`adobe/s3mock:5.2.3`), seeded by a one-shot `curlimages/curl:8.23.0`
  container. MinIO's images can no longer be pulled from Docker Hub or
  quay.io ("pull access denied"), so since 2026-09-12 every functional CI
  leg failed at fixture start-up. Same address (`127.0.0.1:9000`), bucket
  and object path. The compose services are renamed `minio` → `s3` and
  `minio-init` → `s3-init`, the seeded payload is now
  `streamed-from-s3-payload`, and example 07 reads `S3_URL` (was
  `MINIO_URL`).
* Functional suite moved to Behat 4 (`behat/behat ^4.0`; 3.x is no
  longer supported). Behat 4 reads only PHP configuration, so
  `behat.yml` is replaced by `behat.php`; the step definitions in
  `SftpContext` use `#[Given]` / `#[When]` / `#[Then]` attributes
  instead of doc-comment annotations; and a `BeforeSuite` hook builds
  PHPUnit's configuration so failing `Assert::` calls report their
  message (behat/phpunit-assertions-extension 1.0.0 cannot boot on
  Behat 4.0.0 yet).
* toxiproxy fixture image 2.9.0 → 2.13.0.
* The SAST (Psalm taint analysis) workflow can also be started by hand
  (`workflow_dispatch`), like Soak already could.
* Release workflow: tags are now verified against the maintainer's
  public key, committed as `.github/release-signing-key.asc`. Before,
  the runner's keyring was empty, so the GPG check could never pass. The
  workflow also re-fetches the pushed tag before verifying it, so it
  checks the signed annotated tag object rather than a lightweight ref.

### Dependencies

* Dev-dependency floors raised to the current releases
  (`composer bump --dev-only`): behat ^4.0 (see above), php-cs-fixer ^3.95.27,
  eris ^1.3, infection ^0.29.14, phpstan ^2.3.1, phpstan-phpunit ^2.1.1,
  phpstan-strict-rules ^2.1, phpunit ^11.5.57 || ^12.0, rector ^2.7.
  Runtime requirements are unchanged (`psr/log ^3.0` already admits the
  latest 3.0.2).

## 1.0.0 — 2026-05-20

The 1.0 release bundles two passes of work into a single first-stable
cut:

* The **original modernization pass** (PHP 8.2+ floor, typed exception
  hierarchy, ext-ssh2 ≥ 1.4 wrapper, 100% line coverage, CI matrix) —
  bug-fix list `B1`–`B12` and security baseline `S1`–`S5`.
* The **production-grade phases** `P1`–`P11` — atomic uploads, resume,
  recursive directory operations, streaming sources/sinks, progress
  callbacks, retry policies, PSR-3 logging, known-hosts verification,
  security profiles, an opt-in checksum verification seam, and
  hardening + tooling round-outs.

The production-grade work is listed first below (newest), followed by
the [original modernization pass](#original-modernization-pass-2026-05-17).

### Follow-up pass — resolve every partially-done phase (2026-05-19)

This pass closes the named follow-up subtasks created when each partial-
done phase was first marked closed. Net result: every P1–P11 phase is
fully implemented except the explicitly out-of-scope items (Conventional
Commits enforcement, CODE_OF_CONDUCT.md, the 24h soak which needs wall-
clock time rather than code, and Packagist/GPG secret config which is
inherently maintainer-side).

P8 follow-ups:
* New `IDCT\Networking\Ssh\Security\SecurityProfile` enum (Modern /
  Compatible / Legacy). `SftpClient::connect()` gains an optional
  `?SecurityProfile $securityProfile` argument that translates to the
  `$methods` array `ssh2_connect` expects. Modern locks to
  ChaCha20+Poly1305 / curve25519 / Ed25519 / SHA-256-ETM; Compatible
  delegates to libssh2 defaults; Legacy is permissive (with a
  `notice`-level log line whenever used). Wired through the
  Ssh2FunctionsInterface.
* New `IDCT\Networking\Ssh\Auth\AuthFailureRateLimiter` — in-process
  per-host backoff after consecutive auth failures. Off by default;
  enable via `setAuthFailureRateLimiter()`. State is static, keyed by
  `host:port:user`. Defaults: 3-failure threshold, 1s base delay,
  60s cap.
* New `IDCT\Networking\Ssh\Auth\CredentialsLoaderInterface` + default
  `StaticCredentialsLoader`. `SftpClient::setCredentialsLoader()` is
  mutually exclusive with `setCredentials()`; the loader fires once
  per `connect()` so secret-store integrations can rotate credentials
  per host.

P3 follow-ups:
* New `Directory\ConflictPolicy` enum (Overwrite / Skip / Fail) wired
  into `uploadDirectory()` + `downloadDirectory()` via new
  `onConflict` parameters. Default stays Overwrite (existing pre-policy
  behaviour). Skip records the source path in the result's `skipped`
  list; Fail raises `RemoteFilesystemException` (upload) /
  `ConfigurationException` (download).
* New `Directory\SymlinkPolicy` enum (Skip / Follow) — default still
  Skip. Follow recurses through symlinked directories with inode-set
  cycle detection (`(dev, ino)` keys); a detected cycle is recorded
  in `skipped` with a `(cycle)` marker. Download-side symlink-follow
  is a documented gap (ext-ssh2 doesn't expose libssh2's per-link
  target resolution consistently).
* New best-effort mode (`$bestEffort` parameter on both methods).
  When true, per-entry failures are collected into the result's new
  `failures` field (`list<DirectoryFailure>`) instead of aborting the
  walk. New `Directory\DirectoryFailure` value object captures
  `{path, reason, exceptionClass}`.

P4 follow-up:
* Opt-in checksum verification via a pluggable
  `IDCT\Networking\Ssh\Checksum\RemoteHasherInterface`. When set via
  `SftpClient::setRemoteHasher()`, every successful upload /
  resumeUpload / download / resumeDownload computes both sides'
  digests with `hash_file()` and the hasher and throws
  `TransferException` on mismatch.
* Two stock implementations:
  - `ShellSumRemoteHasher` — runs the server's `sha256sum` (or any
    configured sum binary) via `ssh2_exec`. Requires shell access.
  - `RedownloadRemoteHasher` — pulls the file back through
    `downloadStream` and hashes it locally. Works on lockdown-mode
    SFTP servers without shell access; doubles transfer time.
* New `Ssh2FunctionsInterface::exec()` underpins the shell variant.

P11 follow-ups:
* Eris property-based path tests
  (`tests/unit/Path/PathValidatorPropertyTest.php`) complement the
  hand-rolled T1-T6 matrix. 6 properties prove the
  "either accepts safely or rejects with `InvalidPathException`, never
  crashes" contract holds for random byte strings.
* Multi-server matrix: `tests/functional/docker-compose.yml` now also
  runs `linuxserver/openssh-server` (OpenSSH 9.x) on `127.0.0.1:2223`
  alongside the existing atmoz/sftp on 2222. Behat is parameterised
  via `SFTP_HOST` / `SFTP_PORT` / `SFTP_USER` / `SFTP_PASS` env vars.
  CI's `functional` job is now a matrix `{php × {atmoz, openssh}}`.
* New minio S3 source for the upload-from-S3-stream scenario
  (`tests/functional/features/s3-stream.feature`). A one-shot
  `minio-init` container creates a public bucket and seeds a payload;
  the scenario `fopen`s the HTTP URL into `uploadStream` and verifies
  byte-identity. No AWS SDK dependency — plain HTTP.
* New toxiproxy fault-injection scenarios
  (`tests/functional/features/fault-injection.feature`, tagged
  `@slow @toxiproxy`): latency injection + bandwidth cap. The proxy
  is configured per-scenario via toxiproxy's HTTP control API.
* New soak script `tests/soak/soak.php` + manual-trigger workflow
  `.github/workflows/soak.yml`. Defaults to a 15-minute smoke (the
  full plan-mandated 24h target needs a self-hosted runner because of
  GitHub's 6h hosted-job ceiling). Records JSON summary
  (`{cycles, bytes, failures, peak_memory}`) and uploads as a CI
  artifact.

P10 follow-ups:
* New `.github/workflows/release.yml` — triggers on `vX.Y.Z` tags,
  runs the full QA gate, GPG-verifies the tag (rejects unsigned),
  extracts the matching CHANGELOG section as the release body, and
  pings the Packagist webhook when `PACKAGIST_TOKEN` is configured.
  GPG signing and Packagist token are maintainer-side concerns
  documented in [SECURITY.md](SECURITY.md) and the workflow comments
  respectively.
* New `.github/workflows/sast.yml` running Psalm in taint-analysis
  mode. Psalm is downloaded as a standalone phar rather than a
  composer dev-dep — Psalm 5.x's hard `nikic/php-parser ^4.x`
  constraint conflicts with PHPUnit 11's `^5.x`. Checked-in
  `psalm.xml.dist` keeps the config deterministic.
* Conventional Commits enforcement remains deferred (opinionated
  commit-style mandate; the CHANGELOG continues to be hand-written).
  CODE_OF_CONDUCT.md remains deliberately not shipped per maintainer
  preference.

### P10 — Operational maturity (partial — contributor-facing files)

* New [CONTRIBUTING.md](CONTRIBUTING.md): local setup, the three test
  layers (`composer qa` / `composer behat` / `composer infection`),
  coverage + mutation gates, PR checklist, the "no comments unless the
  WHY is non-obvious" rule, sign-off.
* New [COMPATIBILITY.md](COMPATIBILITY.md): SemVer policy spelled out.
  Defines the covered surface (interfaces, public concrete classes,
  enums, named exceptions, public readonly DTO fields) and the
  internal surface (private methods, exception message text, Ssh2
  adapter, lint / coverage / mutation config, Behat suite). Includes
  the deprecation policy (minor-bump deprecation, at least one minor
  cycle before removal in the next major) and the ext-ssh2 / PHP
  floor rules.
* New `.github/ISSUE_TEMPLATE/`:
  - `bug_report.yml` — structured fields for library / PHP / ext-ssh2
    / libssh2 version + SFTP server + minimal repro.
  - `feature_request.yml` — use case first, proposed API second,
    alternatives considered, willing-to-PR dropdown.
  - `config.yml` — disables blank issues, routes security to the
    private advisory, points "how do I..." questions at Discussions.
* New `.github/PULL_REQUEST_TEMPLATE.md` — concise checklist (QA,
  Behat, coverage, mutation gates, CHANGELOG entry, COMPATIBILITY.md
  update if the surface changed, regression test for bug fixes).
* New `.github/dependabot.yml` — weekly composer + github-actions
  groups, dev-dep minor/patch bundled to reduce PR noise.
* Already shipped by P8 (not redone here): SECURITY.md, `composer
  audit` step in CI.
* Deliberately NOT shipping a `CODE_OF_CONDUCT.md` — maintainer
  preference. (Recorded in the user-memory so it doesn't get auto-
  re-added if a future tooling pass scans for "standard project
  files".)
* Deferred to named follow-up subtasks under MYID-4:
  - CodeQL workflow (GitHub CodeQL doesn't officially support PHP — a
    Psalm-as-SAST or third-party scanner is the right substitute, but
    that's a tooling choice rather than a file drop-in).
  - Release automation (`release-please` + `release.yml`) — needs
    Packagist webhook config, repo secrets, and the plan's GPG
    release-signing setup. Multi-week landing, deserves its own task.
  - Conventional Commits enforcement — opinionated commit-style
    mandate; left to maintainer preference.

### P11 — Test additions (partial — mutation testing only)

* **Infection mutation testing is now enforced in CI.** New
  `.github/workflows/ci.yml` job `mutation` (PHP 8.2, post-unit) runs
  `vendor/bin/infection` with `--logger-github` and gates the build on
  the thresholds in `infection.json5`:
  - `minMsi: 85` (current baseline ~86%)
  - `minCoveredMsi: 85` (current baseline ~87%)
  Both gates are 2pp under the actual baseline — strict enough that any
  real test-gap mutant trips the build, lenient enough not to chase
  harmless mutants (operand-reordering on exception messages,
  redundant `(string)` casts) into brittle exact-text assertions.
* `infection.json5` excludes `src/Ssh2/Ssh2Functions.php` — that
  adapter is exercised only by Behat, so unit-suite mutation analysis
  would mark every mutant as survived without signal.
* New `composer infection` script for local parity with CI (runs with
  `XDEBUG_MODE=coverage` + 4 threads).
* The remaining P11 items (multi-server matrix with OpenSSH 9.x /
  ProFTPD, large-file + 24h soak nightly, toxiproxy fault injection,
  property-based path tests via Eris) are tracked as named follow-up
  subtasks under MYID-4 — each carries its own scope, acceptance, and
  reopening criteria. The 500 MB nightly upload task created earlier
  is the first slice of the large-file work.

### P8 — Security hardening (round 2, partial)

* **Known-hosts file support.** `SftpClient::connect()` gains two new
  parameters:
  - `?string $knownHostsFile` — path to an OpenSSH-format
    `known_hosts` file. When set, the server's host key is verified
    against the file before authentication runs.
  - `UnknownHostPolicy $onUnknownHost` — what to do when the server's
    host isn't in the file. `Reject` (default) refuses the connection;
    `TrustOnFirstUse` appends the fingerprint and proceeds.
  Mismatch (host present but with a different key) always refuses the
  connection — `TrustOnFirstUse` does NOT override mismatch.
* New `src/KnownHosts/` namespace: `KnownHostsFile` (parser +
  verifier + appender), `HostKeyDecision` enum
  (`Trusted | Mismatch | NoEntries`), `UnknownHostPolicy` enum.
* Parser supports plain hostspecs, port-qualified `[host]:port`,
  hashed `|1|salt|hash`, and the library's own TOFU keytype
  `sha1-fpr`. Negation, wildcard, `@cert-authority`, and `@revoked`
  entries are skipped (silent — matches OpenSSH's tolerant parser).
* SHA-1 (not SHA-256) is the comparison algorithm:
  `SSH2_FINGERPRINT_SHA256` only appears in libssh2 1.9+, and the
  library ships against `ext-ssh2 >= 1.4`. SHA-1 is still acceptable
  for fingerprint comparison and is exactly the algorithm older
  OpenSSH clients (and `ssh-keygen -E sha1`) use. Standard
  `ssh-rsa`/`ssh-ed25519`/etc. entries are matched by computing SHA-1
  of the decoded key blob.
* TOFU appends use a custom `sha1-fpr` keytype (with the lowercase
  hex fingerprint in the keydata field) rather than a standard
  `ssh-rsa AAAA…` line, because `ext-ssh2` exposes only the
  fingerprint — not the raw host key blob — so we can't write a line
  `ssh(1)` would read back. OpenSSH silently skips unknown keytypes
  when reading the file, so cohabiting with `ssh(1)`'s own entries is
  safe.
* New `SECURITY.md` documents the disclosure policy (GHSA preferred,
  `security@idct.tech` fallback), supported-versions matrix, SLA
  targets (2/5/30 days for ack / triage / fix), and the scope.
* `.github/workflows/ci.yml` runs `composer audit --no-dev --locked`
  on every push; the build fails on any advisory matching the pinned
  dependencies.
* Tests: 21 unit tests for the parser/verifier/appender in
  `tests/unit/KnownHosts/KnownHostsFileTest.php`; 6 connect-integration
  tests in `tests/unit/KnownHosts/ConnectKnownHostsTest.php`; 4 Behat
  scenarios in `known-hosts.feature` (TOFU happy path, repeat-connect
  doesn't double-append, Reject refuses unknown host, tampered file
  surfaces mismatch).
* Deferred to named follow-up subtasks under MYID-4 (will be created
  alongside this CHANGELOG entry):
  - **SecurityProfile enum** (Modern / Compatible / Legacy) + cipher
    / MAC / KEX allow-list — useful but libssh2's defaults are
    reasonable for the common case; payoff is smaller than known-hosts.
  - **Auth-failure rate limit** — the existing retry policy already
    hard-blocks auth-retry per its never-retry list, so the marginal
    value is bounded. Will revisit if a real incident surfaces.
  - **`CredentialsLoaderInterface`** — ergonomic, not security:
    `setCredentials($loader->load($host))` covers the same shape for
    now.
* While fixing the Behat suite, the `the remote directory "..." is
  empty` step was updated to fall back to `removeDirectoryTree()` when
  the entry is a directory (the previous `remove()`-only loop
  accumulated leftover trees across runs).

### P3 — Recursive directory operations

* New `src/Directory/` namespace ships four small value types:
  - `EntryType` enum: `File | Directory | Symlink | Other` (sockets / FIFOs / devices fall into `Other`).
  - `RemoteEntry` readonly: `{path, type, ?size}`.
  - `UploadResult` / `DownloadResult` readonly: `{filesTransferred, bytesTransferred, skipped}`.
* New `SftpClient::walk(string $remoteDir): iterable<RemoteEntry>` — post-order generator (children before their parent). Useful for `rm -rf`, archive backup, audits.
* New `SftpClient::uploadDirectory(string $localDir, string $remoteDir, bool $createRemoteDir = true, ?ProgressListenerInterface)`: recursive upload. Walks the local tree via `RecursiveIteratorIterator` (top-down so dirs land before files), `mkdir`s each subdir, and delegates per-file transfer to `upload()` — so atomic write, retry, file-size verification, and progress emission all apply per file. Symlinks under the local tree are skipped and listed in `UploadResult::$skipped`.
* New `SftpClient::downloadDirectory(string $remoteDir, string $localDir, ?ProgressListenerInterface): DownloadResult` — mirror image. Creates the local destination if missing; delegates per-file to `download()`. Remote symlinks are skipped.
* New `SftpClient::removeDirectoryTree(string $remoteDir): self` — post-order recursion. `sftpUnlink`s files and symlinks, `sftpRmdir`s empty directories, removes `$remoteDir` itself last. Server permission failures surface as `RemoteFilesystemException` with the offending path.
* Internal: `entryType()` classifies remote paths via `lstat()` on the SFTP stream wrapper (mode bits) with a fallback to `sftpStat()` for older libssh2 builds that don't expose lstat through the URL stat path.
* Tests: 22 new unit tests in `tests/unit/DirectoryOperationsTest.php` cover walk ordering, symlink classification, the lstat→sftpStat fallback chain, nested round-trips (≥ 3 levels with mixed empty / non-empty dirs), per-method failure paths. 3 small VO tests in `tests/unit/Directory/ValueObjectsTest.php`. 2 Behat scenarios in `directory-ops.feature` round-trip a nested tree and exercise `removeDirectoryTree` against the live atmoz/sftp container.
* Plan deltas (deferred to the follow-up pass on 2026-05-19, see top of
  this changelog):
  - **Follow-symlinks-with-cycle-detection.** Ship default is "skip symlinks" only; the opt-in follow mode with inode tracking is deferred.
  - **Conflict modes (skip / fail).** Ships overwrite-only (atomic rename does this naturally for files; `mkdir` is idempotent).
  - **Best-effort partial-failure mode.** Ships abort-on-first-failure (the plan's default); the best-effort variant that returns the list of failures is deferred.

### P6 — Streaming sources/sinks & progress callbacks

* `ProgressListenerInterface` (declared in P1, unwired until now) is wired
  into every SFTP transfer path: `upload()`, `download()`, `resumeUpload()`,
  `resumeDownload()`, `uploadStream()`, `downloadStream()`. Pass an
  implementation via the new optional `?ProgressListenerInterface $progress`
  argument. SCP transfers are NOT wired — ext-ssh2 doesn't expose
  libssh2's per-chunk callbacks for `scp_send` / `scp_recv`.
* Lifecycle contract enforced by `SftpClient`:
  `started($operation, $totalBytes)` → zero or more `progress($bytesDone)` →
  exactly one of `completed($bytesDone)` or `failed(\Throwable)`. The
  terminator covers the *whole* operation, so atomic upload's rename
  failure surfaces as `failed()` rather than a stray `completed()`.
* New `chunkSize` constructor argument + `setChunkSize(int)` /
  `getChunkSize()`. Defaults to `SftpClient::DEFAULT_CHUNK_SIZE` (1 MiB);
  controls per-chunk `fread`/`fwrite` size and progress emission cadence.
  Constructor / setter throw `ConfigurationException` on `< 1`.
* New `uploadStream(resource $stream, string $remote, ?int $expectedSize,
  ?ProgressListenerInterface)` and `downloadStream(string $remote,
  resource $stream, ?ProgressListenerInterface): int`. uploadStream
  honors the atomic-uploads flag (writes to `.partial-{uuid}`, then
  renames); downloadStream returns the byte count written to the sink.
  Both throw `ConfigurationException` if `$stream` is not an open
  resource; uploadStream also validates `$expectedSize >= 0`.
* Internal: `stream_copy_to_stream()` calls in all transfer paths
  replaced by a new chunked helper `copyWithProgress()` that emits
  `progress($bytesDone)` after each successful chunk write. Avoids
  `feof()` (unreliable on some libssh2 stream wrappers) — uses
  `fread() === ''` as the EOF signal.
* `statSize()` now returns `int<0, max>|null` so progress listeners get
  a type-safe non-negative total.
* Tests: 22 new unit tests in `tests/unit/StreamingAndProgressTest.php`
  (lifecycle on success/failure for upload, download, resume*, stream
  variants; chunkSize cadence; validation guards). 3 new Behat scenarios
  in `streaming-progress.feature` exercise `uploadStream` from
  `php://memory`, `downloadStream` into an in-memory sink, and the
  end-to-end progress lifecycle.
* Plan deviation noted: the §P6 plan also suggested a minio (S3)
  docker-compose scenario for the "upload from S3 stream" round-trip.
  Skipped — adds a whole second container and an AWS SDK dep for
  marginal extra coverage over the in-memory stream test, which already
  proves any PHP stream resource flows through `uploadStream`. Can
  revisit if a real S3 acceptance environment surfaces.

### P4 — Atomic transfers & resume

* **Atomic uploads, default on.** `SftpClient::upload()` now writes to a
  hidden `{dir}/.{basename}.partial-{8hex}` sibling and atomically renames
  onto the final path on success. On failure, the partial is best-effort
  `sftpUnlink`'d so dropped uploads don't pile up. Toggle off via
  `disableAtomicUploads()` for servers that reject overwrite-on-rename;
  query via `getAtomicUploads()`. Constructor signature gains a fourth
  positional arg `bool $atomicUploads = true` (existing call sites with
  fewer args are unaffected). SCP uploads are NOT atomic — SCP is a
  one-shot push with no rename step.
* **`resumeUpload(string $local, string $remote, ?int $offset = null)`.**
  Appends to a deterministic `{dir}/.{basename}.resume` sibling using
  libssh2's `r+b` + seek (the `ab` wrapper accepts open but its `fwrite`
  returns false). When `$offset` is null, the client stats the partial
  and resumes from its current size; a caller-supplied offset overrides
  the auto-detect. Failures preserve the partial so the next call picks
  up where this one left off (contrast: atomic upload unlinks the
  partial on failure).
* **`resumeDownload(string $remote, string $local, ?int $offset = null)`.**
  Appends to an existing local file; when offset is null, stats the local
  file to derive the resume point. Returns successfully without re-opening
  the remote stream when the local size already equals the remote — safe
  to call after a previous successful resume.
* Argument validation on both resume methods: negative offsets and
  offsets beyond the source size raise `ConfigurationException`.
* Tests: 28 new unit tests in `tests/unit/AtomicUploadAndResumeTest.php`
  covering happy paths, partial cleanup, rename failure, size mismatch,
  offset auto-detection, validation, no-op-on-completed, plus a
  reflection-based test for the `seekOrThrow` defensive guard. 4 new
  Behat scenarios in `atomic-and-resume.feature` round-trip atomic
  uploads, resume uploads from a server-side partial, resume downloads
  into a partial local file, and the noop-on-completed case against the
  live atmoz/sftp container.
* **Checksum verification (plan §P4) deferred to a follow-up.** The
  proposed flow needs `ssh2_exec("sha256sum ...")` to verify on the
  server side, which assumes shell access and the binary on PATH —
  environment-dependent enough that a half-implementation would be worse
  than what we ship today (size verification, atomic write, resume).
  Will revisit when there's a concrete acceptance environment for the
  exec path.

### P1 (revised) — single-package public surface + domain-grouped layout

* The standalone `idct/sftp-client-contracts` package is gone. Everything
  it carried — `SftpClientInterface`, `CredentialsInterface`, the
  `AuthMode` / `FingerprintAlgorithm` / `FingerprintEncoding` enums,
  `RetryPolicyInterface`, `ProgressListenerInterface`, `PathValidator`,
  `InvalidPathException` — now lives in `src/` alongside the rest of the
  library. A separate package was overkill for a single-purpose library;
  this collapses the maintenance surface.
* **Source layout reorganised into per-domain sub-namespaces:**

  | Old FQN | New FQN |
  |---|---|
  | `IDCT\Networking\Ssh\AuthMode` | `IDCT\Networking\Ssh\Auth\AuthMode` |
  | `IDCT\Networking\Ssh\Credentials` | `IDCT\Networking\Ssh\Auth\Credentials` |
  | `IDCT\Networking\Ssh\CredentialsInterface` | `IDCT\Networking\Ssh\Auth\CredentialsInterface` |
  | `IDCT\Networking\Ssh\FingerprintAlgorithm` | `IDCT\Networking\Ssh\HostKey\FingerprintAlgorithm` |
  | `IDCT\Networking\Ssh\FingerprintEncoding` | `IDCT\Networking\Ssh\HostKey\FingerprintEncoding` |
  | `IDCT\Networking\Ssh\RetryPolicyInterface` | `IDCT\Networking\Ssh\Retry\RetryPolicyInterface` |
  | `IDCT\Networking\Ssh\ExponentialBackoffRetryPolicy` | `IDCT\Networking\Ssh\Retry\ExponentialBackoffRetryPolicy` |
  | `IDCT\Networking\Ssh\NoRetryPolicy` | `IDCT\Networking\Ssh\Retry\NoRetryPolicy` |
  | `IDCT\Networking\Ssh\PathValidator` | `IDCT\Networking\Ssh\Path\PathValidator` |
  | `IDCT\Networking\Ssh\ProgressListenerInterface` | `IDCT\Networking\Ssh\Progress\ProgressListenerInterface` |
  | `IDCT\Networking\Ssh\Ssh2Functions` | `IDCT\Networking\Ssh\Ssh2\Ssh2Functions` |
  | `IDCT\Networking\Ssh\Ssh2FunctionsInterface` | `IDCT\Networking\Ssh\Ssh2\Ssh2FunctionsInterface` |

  `SftpClient`, `SftpClientInterface`, and everything under
  `IDCT\Networking\Ssh\Exception\` keep their FQNs. The single-root
  exception hierarchy stays visually grouped in one directory so the
  `SshException` parent is obvious at a glance.

  Consumer impact: update `use` statements for any class you reference
  by FQN (mechanical search-and-replace using the table above). Behaviour
  is unchanged.
* Marker exception interfaces (`SshExceptionInterface`,
  `AuthenticationExceptionInterface`, `ConfigurationExceptionInterface`,
  `ConnectionExceptionInterface`, `RemoteFilesystemExceptionInterface`,
  `TransferExceptionInterface`) are **removed**. Consumers should catch by
  the concrete classes instead — every library exception now extends a
  single root, `SshException`, so `catch (SshException $e)` is the
  one-liner to catch anything this library throws. The concrete leaves
  (`AuthenticationException`, `ConfigurationException`,
  `ConnectionException`, `RemoteFilesystemException`, `TransferException`,
  `InvalidPathException`) are unchanged in name and FQN.
* `InvalidPathException` now extends `ConfigurationException` (not
  `\InvalidArgumentException`) so the single-parent rule holds end-to-end.
  `catch (ConfigurationException $e)` still catches it; the only behaviour
  loss is that `$e instanceof \InvalidArgumentException` is now `false` —
  a very narrow case in practice.
* The `repositories` entry pointing at `contracts/` is removed from
  `composer.json`, as is the `idct/sftp-client-contracts` requirement.
  `composer.lock` is regenerated.
* `.github/workflows/contracts-split.yml` is deleted — no separate repo to
  push to anymore.
* If you (a) implemented `SftpClientInterface` in your own code and (b)
  caught exceptions by marker interface, the only edit required is
  swapping the marker name for the concrete name (`AuthenticationException`,
  etc.). If you only used the package as a consumer, nothing changes.

### P5 — Retry policy & connection lifecycle

* `connect()`, `upload()`, `download()`, `scpUpload()`, `scpDownload()` now
  go through a configurable retry policy. Filesystem ops (`remove`,
  `rename`, `makeDirectory`, `removeDirectory`, etc.) deliberately do
  **not** auto-retry — those failures are usually permanent (the file
  isn't there, the rename collision is real) and retrying masks bugs.
* Two stock policies in `src/`:
  - `ExponentialBackoffRetryPolicy` (the new default): 5 retries, 200 ms
    base, 30 s cap, ±30% multiplicative jitter. Exposes its parameters as
    readonly constructor arguments for tuning.
  - `NoRetryPolicy`: returns 0 immediately for every call — restores the
    pre-P5 single-attempt behaviour for callers that want it.
* `RetryPolicyInterface` (declared in P1) is now wired.
* `SftpClient::setRetryPolicy()` / `getRetryPolicy()` added to the
  interface. Constructor accepts an optional third arg
  (`new SftpClient($verifyFileSize, $ssh2, $retryPolicy)`).
* **Never-retry hard rules** (enforced by `SftpClient` regardless of
  policy): `AuthenticationException` (retrying a rejected password is how
  IP bans get earned), `ConfigurationException`, `InvalidPathException`.
* **Retryable exceptions**: `ConnectionException` always; `TransferException`
  only when its message starts with one of a small allowlist of clearly
  transient fragments (`Failed to copy`, `Unable to open remote`,
  `Could not SCP-download`, `Could not SCP-upload`).
* **Lazy reconnect**: when retry catches an error and a session is
  established, the client calls `ping()`; if ping reports the session
  dead, `doConnect()` runs once (bypassing the retry wrapper to avoid
  recursion) before the next attempt. Stored connect args (host, port,
  timeout, fingerprint, algorithm, encoding) are reused, so users get
  transparent re-establishment after transient network failures.
* New `SftpClient::ping(): bool` — cheap liveness probe (`ssh2_sftp_stat`
  on `/`). Contract: never throws. Use as a keepalive or to detect dead
  sessions in your own code.
* Idle timeout + true circuit breaker explicitly **deferred** — short PHP
  request lifecycle makes idle less relevant, and the policy's
  `maxRetries` cap acts as a simple circuit guard.

### P7 — PSR-3 logger integration

* `SftpClient` was already `LoggerAwareInterface`; now it actually calls
  the logger. Default is still `NullLogger`, so installing this change is
  invisible until you `setLogger(...)`.
* Log points / levels:
  - `connect()` attempt + ok (`info`); transport failure, fingerprint
    failures, SFTP-subsystem failure (`error`).
  - Auth success (`info`), auth rejection (`notice`).
  - `download` / `upload` start (`debug`), end (`info`, with `bytes` +
    `duration_ms`).
  - `scpDownload` / `scpUpload` start (`debug`), end (`info`, with
    `duration_ms`).
  - `remove` / `rename` / `makeDirectory` / `removeDirectory` (`debug`).
  - `close()` (`debug`); unexpected disconnect-exception (`warning`).
* Every record carries a base context: `correlation_id` (16-char hex,
  fresh per `connect()`, cleared on `close()`), `host`, `port`. Use it to
  group operations in log aggregation.
* New `setLogContext(array $context): self` merges caller-supplied static
  context (e.g. `request_id`, `tenant_id`) into every record. The keys
  `correlation_id`, `host`, and `port` are reserved and silently stripped
  from caller input.
* Sensitive-value guard: a new lint test
  (`tests/unit/LoggerRedactionLintTest.php`) scans every file in `src/`
  and fails the build if any statement that contains a log call also
  contains the literal tokens `password` or `passphrase`. Conservative —
  false positives possible, but the cost of a real leak is high enough to
  justify them.
* `composer.json` `suggest:` advertises `monolog/monolog` as the typical
  consumer-side plug-in.

### P1 (original) — companion contracts package (superseded above)

* (Originally shipped a standalone `idct/sftp-client-contracts` package
  under `contracts/`. Reverted in the revision entry at the top of this
  release — the interfaces / enums / `PathValidator` now live in `src/`
  alongside the implementation, and the marker exception interfaces are
  removed in favour of a single concrete `SshException` parent.)
* **Behavioural shift (internal, still in effect):**
  `Credentials::authorizeSshConnection()` moved to `SftpClient::authorize()`
  (private) so `CredentialsInterface` stays pure-data. If you were calling
  `Credentials::authorizeSshConnection()` directly (you almost certainly
  weren't — it took an ext-ssh2 resource), that's gone.

### P2 — Path safety & input validation

* New `IDCT\Networking\Ssh\PathValidator`. Public API:
  - `validateRemotePath(string $path, bool $allowAbsolute = true, int $maxLength = 4096): string`
  - `joinRemote(string $prefix, string $path): string`
* Every `SftpClient` method that takes a remote path now validates it
  **before** any SFTP I/O: `download`, `upload`, `scpDownload`, `scpUpload`,
  `remove`, `rename`, `getFileList`, `stat`, `makeDirectory`,
  `removeDirectory`, `fileExists`.
* Rejected inputs throw `IDCT\Networking\Ssh\Exception\InvalidPathException`
  (extends `ConfigurationException`, which in turn extends `SshException`,
  so `catch (SshException $e)` or `catch (ConfigurationException $e)` both
  pick it up). Rejection rules:
  - empty string
  - any null byte (`\0`)
  - any CR/LF (`\r`/`\n`) or other C0/DEL control character
  - any path component equal to `.` or `..` (traversal)
  - paths longer than 4096 bytes by default (configurable per call)
  - if `allowAbsolute` is false: paths starting with `/`
* **Breaking-ish behaviour change (T6 in the plan):** absolute remote
  paths now *bypass* the configured remote prefix instead of being
  concatenated. Before P2, `setRemotePrefix('/uploads/'); upload($f, '/abs/dest')`
  silently produced the nonsensical path `/uploads//abs/dest`. After P2,
  the absolute path is honoured as-is (`/abs/dest`) and the prefix is
  ignored. Callers that were unknowingly relying on the broken behaviour
  will see writes land in a different place — review your prefix usage if
  you mix relative and absolute remote names. Relative paths are
  unaffected.

### Original modernization pass (2026-05-17)

The modernization milestone (closed internally on 2026-05-17, rolled
into 1.0.0). PHP 8.2+ floor, full type coverage, typed exception
hierarchy, 100% unit-test line coverage, Behat integration tests against
a dockerised SFTP fixture, GitHub Actions CI on PHP 8.2/8.3/8.4.

The bug-fix matrix (`B1`–`B12`) and security baseline (`S1`–`S5`)
referenced throughout the entries below are the original modernization
identifiers tracked under MYID-4 in Asana.

#### Breaking changes
* PHP `>=8.2` required (was 5.4).
* `ext-ssh2 >=1.4` required (was 0.12).
* `AuthMode` is now a backed `enum`: `AuthMode::Password`, `AuthMode::PublicKey`,
  `AuthMode::Both`, `AuthMode::None`. Old `AuthMode::PASSWORD` etc. removed.
* `Credentials` is `final readonly`; construct via the named factories
  (`withPassword`, `withPublicKey`, `withBoth`, `withNone`). Property setters
  are gone.
* All thrown exceptions are now subclasses of `IDCT\Networking\Ssh\Exception\SshException`
  (a `RuntimeException`). Bare `\Exception` is no longer thrown anywhere.
* `connect()` signature extended with `?int $timeoutSeconds`,
  `?string $expectedFingerprint`, `FingerprintAlgorithm $fingerprintAlgorithm`,
  `FingerprintEncoding $fingerprintEncoding`. Existing callers passing only
  `$host` / `$port` continue to work.
* `getFileList()` now filters `.` and `..` by default. Pass
  `includeDotEntries: true` for the old behaviour.

#### Bug fixes
* **B1** `download()` "different file size" message no longer references an
  undefined `$localFilePath` variable.
* **B2** `Credentials::authorizeSshConnection()` handles every `AuthMode` (no
  more implicit-`null` fall-through).
* **B3** `AuthMode::Both` now requires BOTH legs to succeed; pubkey failures
  are no longer silently swallowed.
* **B4** SFTP URI building uses `intval($sftp)` consistently — works under
  PHP 8 + ext-ssh2 1.4 without `TypeError` and without "Resource id #N" URIs.
* **B5** `download()`/`upload()` use `stream_copy_to_stream` inside `try/finally`,
  so file descriptors are never leaked on the error path.
* **B6** `rename()` applies the remote prefix to BOTH source and destination.
* **B7** Removed `return $this;` from constructors (dead code).
* **B8** `setUsername(null)` no longer triggers PHP 8.1+ `strlen(null)` deprecation.
* **B9** `getFileList()` uses `!== false` so a file literally named `"0"` doesn't
  exit the loop early.
* **B10** `close()` calls `ssh2_disconnect()` instead of the broken
  `ssh2_exec($conn, 'logout')` pattern (which leaked channels and never
  actually disconnected).
* **B11** `getFileList()`/`download()`/`upload()` close handles in `finally`
  blocks — no leaks on exception.
* **B12** `Credentials` validation messages now name the actual mode the user
  selected, not always "BOTH mode".

#### Security hardening
* **S1** `connect()` accepts `expectedFingerprint` + algorithm/encoding enums;
  a mismatch immediately disconnects before authentication.
* **S2** Adapter `Ssh2Functions` is the single `@`-suppressed boundary; the
  wrapper layer surfaces typed exceptions instead of raw warnings.
* **S3** Password and passphrase parameters marked `#[\SensitiveParameter]`;
  `Credentials::__debugInfo()` redacts the stored values from `var_dump` /
  `print_r` / error-log output.
* **S4** `makeDirectory()` default mode dropped from `0777` to `0755`.
* **S5** `connect()` accepts `timeoutSeconds` and probes via
  `stream_socket_client()` before initiating the SSH handshake.

#### Tooling
* PHPStan level `max` (level 10) on `src/` with strict rules.
* PHPUnit 11 / 12 with 100% line coverage gate (`tests/bin/check-coverage.php`).
* Behat 3 functional suite against `atmoz/sftp` docker fixture.
* Infection 0.29 mutation testing (`min-msi=85`, `min-covered-msi=95`).
* PHP-CS-Fixer 3 with `@PER-CS2.0` + `@PHP82Migration`.
* Rector 2 with PHP 8.2 level set.
* GitHub Actions matrix across PHP 8.2 / 8.3 / 8.4.

## 0.4.0 — 2018-06-04 [Release Candidate]

* Changed CHANGELOG format to Markdown.
* Added README.md.
* Removed `integration-tests` folder. Added usage descriptions in the README.md.
* Dropped support for php 5.3.x

## 0.3.2 — 2017-03-26

* Added file size verification, fixed prefixes usage, added directory management
  methods, added `fileExists` method.

## 0.3.0 — 2017-03-22

* Changed the behavior of methods as a workaround for PHP SSH2 bug
  https://bugs.php.net/bug.php?id=71376
  Restored previous behavior with `intval` of SFTP Resource Handle.
* Merged PR #6 by `pedrofornaza`.
* Initialized tests scope: with TODOs.

## 0.2.0 — 2017-02-09

* Changed the behavior of methods as a workaround for PHP SSH2 bug
  https://bugs.php.net/bug.php?id=71376

## 0.1.0 — 2014-08-16

* Packagist support.
* Added changelog.rst

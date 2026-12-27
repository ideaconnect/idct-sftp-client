Feature: Atomic uploads and resume semantics
  In order to survive mid-transfer network failures
  As a developer using idct/sftp-client
  I want partial files cleaned up on failure, and resumable transfers on demand

  Background:
    Given I have a connected SFTP client
    And the remote directory "/data" is empty

  Scenario: Atomic upload renames the partial onto the final path
    Given I have a local file "atomic.txt" containing "atomic upload"
    When I upload "atomic.txt" to "/data/atomic.txt" with atomic mode on
    Then the remote file "/data/atomic.txt" contains "atomic upload"
    And no remote partial file is left behind in "/data"

  # Both fixtures run OpenSSH's sftp-server, which refuses a plain SFTP
  # rename onto an existing file. The client then moves the old file to
  # a hidden .{basename}.backup-{hex} sibling, renames the partial into
  # place and deletes the backup (#34). The listings include hidden
  # entries, so they show that no partial or backup is left.

  Scenario: An upload with the default settings replaces an existing file
    Given I have a local file "first.txt" containing "first version"
    And I have a local file "second.txt" containing "second version"
    When I upload "first.txt" to "/data/doc.txt"
    And I upload "second.txt" to "/data/doc.txt"
    Then no error is reported
    And the remote file "/data/doc.txt" contains "second version"
    When I getFileList "/data" with dot entries
    Then the file list contains exactly: ., .., doc.txt

  Scenario: uploadStream with the default settings replaces an existing file
    Given the remote file "/data/doc.txt" already contains "first version"
    And I have an in-memory stream containing "second version"
    When I uploadStream to "/data/doc.txt"
    Then no error is reported
    And the remote file "/data/doc.txt" contains "second version"
    When I getFileList "/data" with dot entries
    Then the file list contains exactly: ., .., doc.txt

  Scenario: resumeUpload replaces an existing file
    Given the remote file "/data/doc.txt" already contains "first version"
    And I have a local file "second.txt" containing "second version"
    When I resume upload of "second.txt" to "/data/doc.txt"
    Then no error is reported
    And the remote file "/data/doc.txt" contains "second version"
    When I getFileList "/data" with dot entries
    Then the file list contains exactly: ., .., doc.txt

  Scenario: An upload onto a directory fails and leaves the directory where it is
    Given the remote file "/data/doc.txt/keep.txt" already contains "keep"
    And I have a local file "second.txt" containing "second version"
    When I upload "second.txt" to "/data/doc.txt"
    Then a transfer error is reported
    And the remote file "/data/doc.txt/keep.txt" contains "keep"
    When I getFileList "/data" with dot entries
    Then the file list contains exactly: ., .., doc.txt

  Scenario: Resume an upload from a server-side partial
    Given I have a local file "long.bin" containing "AAAABBBBCCCCDDDD"
    And a remote partial "/data/.long.bin.resume" exists with contents "AAAA"
    When I resume upload of "long.bin" to "/data/long.bin"
    Then the remote file "/data/long.bin" contains "AAAABBBBCCCCDDDD"
    And no remote partial file is left behind in "/data"

  # With a remote hasher the partial is compared before it is moved onto
  # the destination (#83). "GOOD-OLD" must survive a mismatch, and the
  # .resume partial must go, so that the next call starts over.
  Scenario: A resumed upload that fails its checksum leaves the destination as it was
    Given the remote file "/data/doc.txt" already contains "GOOD-OLD"
    And a remote partial "/data/.doc.txt.resume" exists with contents "QQQQ"
    And I have a local file "new.txt" containing "NEW content"
    And the client uses a RedownloadRemoteHasher with algorithm "sha256"
    When I resume upload of "new.txt" to "/data/doc.txt"
    Then a transfer error is reported
    And the remote file "/data/doc.txt" contains "GOOD-OLD"
    When I resume upload of "new.txt" to "/data/doc.txt"
    Then the remote file "/data/doc.txt" contains "NEW content"
    When I getFileList "/data" with dot entries
    Then the file list contains exactly: ., .., doc.txt

  Scenario: An upload that fails its checksum leaves the existing file in place
    Given the remote file "/data/doc.txt" already contains "first version"
    And I have a local file "second.txt" containing "second version"
    And the client uses a remote hasher whose first digest is wrong
    When I upload "second.txt" to "/data/doc.txt"
    Then a transfer error is reported
    And the remote file "/data/doc.txt" contains "first version"
    When I getFileList "/data" with dot entries
    Then the file list contains exactly: ., .., doc.txt

  Scenario: Resume a download from a server-side source into a partial local file
    Given I have a local file "partial-dl.bin" containing "AAAA"
    And the remote file "/data/source.bin" already contains "AAAABBBBCCCC"
    When I resume download of "/data/source.bin" to "partial-dl.bin"
    Then the local file "partial-dl.bin" contains "AAAABBBBCCCC"

  Scenario: Resume download is a no-op when the local file already matches
    Given I have a local file "done.bin" containing "complete"
    And the remote file "/data/done.bin" already contains "complete"
    When I resume download of "/data/done.bin" to "done.bin"
    Then the local file "done.bin" contains "complete"

  Scenario: Resume upload with an explicit byte offset honours the caller-supplied value
    # The README documents that resumeUpload can take an `offset:` argument
    # to skip auto-detection. The seed partial below holds the first 4
    # bytes ("AAAA"); the local source has 16. Passing offset=4 explicitly
    # tells the client to start from byte 4 rather than re-statting the
    # remote partial — same net result, different decision path.
    Given I have a local file "explicit.bin" containing "AAAABBBBCCCCDDDD"
    And a remote partial "/data/.explicit.bin.resume" exists with contents "AAAA"
    When I resume upload of "explicit.bin" to "/data/explicit.bin" with explicit offset 4
    Then the remote file "/data/explicit.bin" contains "AAAABBBBCCCCDDDD"
    And no remote partial file is left behind in "/data"

  Scenario: Resume upload refuses an offset beyond the server-side partial
    # A write at byte 8 of a 4-byte partial would leave 4 zero bytes in the
    # gap, and the rename would put that file on the destination.
    Given the remote file "/data/short.bin" already contains "previous"
    And a remote partial "/data/.short.bin.resume" exists with contents "AAAA"
    And I have a local file "short.bin" containing "AAAABBBBCCCC"
    When I resume upload of "short.bin" to "/data/short.bin" with explicit offset 8
    Then a configuration error is reported
    And the remote file "/data/short.bin" contains "previous"
    And the remote file "/data/.short.bin.resume" contains "AAAA"

  Scenario: Resume download with an explicit byte offset cuts the local file back to it
    # The local file is longer than the offset: the caller does not trust
    # what follows byte 4 and has it downloaded again.
    Given I have a local file "redo-tail.bin" containing "AAAAXXXX"
    And the remote file "/data/redo-tail.bin" already contains "AAAABBBBCCCC"
    When I resume download of "/data/redo-tail.bin" to "redo-tail.bin" with explicit offset 4
    Then no error is reported
    And the local file "redo-tail.bin" contains "AAAABBBBCCCC"

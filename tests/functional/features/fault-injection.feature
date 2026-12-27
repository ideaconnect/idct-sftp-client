@slow @toxiproxy
Feature: Behaviour under controlled network faults
  In order to verify retry / resume / progress hold up under real
  network adversity
  As a developer using idct/sftp-client
  I want toxiproxy-injected latency, bandwidth, and packet-loss to
  exercise the failure surfaces

  Background:
    Given I have a toxiproxy SFTP proxy named "sftp-fault" to atmoz on port 22122
    And I have a connected SFTP client via the "sftp-fault" proxy
    And the remote directory "/data" is empty

  Scenario: A high-latency network still round-trips a small file
    Given a 500ms latency toxic is added to "sftp-fault"
    And I have a local file "lat.txt" containing "high-latency-payload"
    When I upload "lat.txt" to "/data/lat.txt"
    Then the remote file "/data/lat.txt" contains "high-latency-payload"

  Scenario: A bandwidth cap still completes a small upload and reports progress
    Given a 4096-byte-per-second bandwidth toxic is added to "sftp-fault"
    And a progress listener is attached
    And I have a local file "bw.txt" containing "0123456789ABCDEF"
    When I upload "bw.txt" to "/data/bw.txt" with the listener
    Then the listener observed the lifecycle started, progress, completed for "upload"
    And the remote file "/data/bw.txt" contains "0123456789ABCDEF"

  Scenario: A killed session is lazily reconnected on the next operation
    # Toxiproxy `disable` resets every connection through the proxy
    # without tearing the proxy itself down — perfect simulation of a
    # network blip that drops the SSH session while the client object
    # is still alive. The retry wrapper inside SftpClient should
    # detect the dead session via ping(), reconnect transparently
    # using the stored connect args, and complete the second upload.
    Given I have a local file "first.txt" containing "before-the-blip"
    When I upload "first.txt" to "/data/first.txt"
    Then the remote file "/data/first.txt" contains "before-the-blip"
    Given the "sftp-fault" proxy is disabled
    And the "sftp-fault" proxy is enabled
    And I have a local file "second.txt" containing "after-the-blip"
    When I upload "second.txt" to "/data/second.txt"
    Then the remote file "/data/second.txt" contains "after-the-blip"

  Scenario: An upload waits for a server that is away for a moment
    # The proxy refuses the first two reconnects. Each one is a failed
    # attempt of the retry policy, so the client waits and asks again.
    Given I have a local file "away.txt" containing "after-the-outage"
    And the "sftp-fault" proxy comes back at retry 3
    And the "sftp-fault" proxy is disabled
    When I upload "away.txt" to "/data/away.txt"
    Then no error is reported
    And the client retried at least 3 times
    And the remote file "/data/away.txt" contains "after-the-outage"

  Scenario: downloadDirectory reconnects when the session dropped before the call
    Given I have a local directory "blip-tree" with files:
      | path      | contents |
      | a.txt     | aaa      |
      | sub/b.txt | bb       |
    When I uploadDirectory "blip-tree" to "/data/blip-tree"
    Given the "sftp-fault" proxy is disabled
    And the "sftp-fault" proxy is enabled
    When I downloadDirectory "/data/blip-tree" to "blip-back"
    Then no error is reported
    And the local file "blip-back/a.txt" contains "aaa"
    And the local file "blip-back/sub/b.txt" contains "bb"

  Scenario: uploadDirectory with onConflict=Skip keeps an existing file when the session dropped before the call
    Given the remote file "/data/blip-up/old.txt" already contains "SERVER"
    And I have a local directory "blip-up" with files:
      | path      | contents |
      | old.txt   | LOCAL    |
      | new.txt   | new      |
      | sub/a.txt | aaa      |
    And the "sftp-fault" proxy is disabled
    And the "sftp-fault" proxy is enabled
    When I uploadDirectory "blip-up" to "/data/blip-up" with policies "onConflict=Skip"
    Then no error is reported
    And the upload result reports 1 skipped entry
    And the remote file "/data/blip-up/old.txt" contains "SERVER"
    And the remote file "/data/blip-up/new.txt" contains "new"
    And the remote file "/data/blip-up/sub/a.txt" contains "aaa"

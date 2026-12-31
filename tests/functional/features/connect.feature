Feature: Connecting to an SFTP server
  In order to talk to a remote host
  As a developer using idct/sftp-client
  I want predictable behaviour for each authentication mode

  Scenario: Successful password authentication
    When I connect with password authentication
    Then the connection succeeds

  Scenario: Rejected password authentication
    When I connect with a wrong password
    Then authentication is rejected

  Scenario: Successful public-key authentication
    When I connect with public-key authentication
    Then the connection succeeds

  Scenario: Host-key fingerprint mismatch aborts the connection
    When I connect requiring the SHA-1 fingerprint "00112233445566778899aabbccddeeff00112233"
    Then the connection fails with a fingerprint mismatch

  Scenario: Pinning the server's real SHA-1 fingerprint, upper case with colons, connects
    When I connect pinning the server's SHA-1 host key fingerprint in upper case with colons
    Then the connection succeeds

  Scenario: Pinning the server's real SHA-256 fingerprint with the default algorithm
    When I connect pinning the server's SHA-256 host key fingerprint with the default algorithm
    Then the connection succeeds if ext-ssh2 has SHA-256 fingerprints, and otherwise asks for ext-ssh2 1.6.1

  Scenario: Many short sessions in a row with a connect timeout are all let in
    # OpenSSH 9.8+ counts a connection without a login (1 second each) and
    # refuses the address once more than 15 seconds have added up. A red run
    # leaves the address refused for about 15 seconds, so scenarios after it
    # can fail too.
    When I open and close 30 sessions in a row with a connect timeout of 5 seconds
    Then the connection succeeds

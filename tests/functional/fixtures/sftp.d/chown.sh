#!/bin/sh
# atmoz/sftp runs scripts in /etc/sftp.d/ as root before sshd starts.
# Make the volume writable by the tester user (uid 1001 per docker-compose.yml).
chown -R 1001:1001 /home/tester/data
chmod 755 /home/tester/data
# Give the user a home directory inside its chroot. sshd then starts the
# SFTP session in /home/tester (inside the chroot) instead of the
# root-owned chroot root, so the login directory is not `/`, as on a
# server without a chroot, and relative remote paths resolve against it.
mkdir -p /home/tester/home/tester
chown 1001:1001 /home/tester/home/tester

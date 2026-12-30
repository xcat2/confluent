#!/bin/sh
# ssh-add asks again forever while the passphrase is wrong
case "$1" in "Bad passphrase"*) exit 1;; esac
echo $CONFLUENT_SSH_PASSPHRASE
